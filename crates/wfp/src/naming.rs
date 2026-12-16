/// 描述字段固定前缀：`AppGuard|1|<Feature>|<payload>`。
pub const DESCRIPTION_ROOT: &str = "AppGuard|1|";
pub const DESCRIPTION_FORMAT_VERSION: &str = "1";

pub fn description_prefix(feature: &str) -> String {
    format!("{DESCRIPTION_ROOT}{feature}|")
}

pub fn filter_description(feature: &str, payload: &str) -> String {
    format!("{}{}", description_prefix(feature), payload)
}

pub fn display_name(feature: &str) -> String {
    format!("AppGuard_{feature}")
}

pub fn is_our_description(description: &str) -> bool {
    description.starts_with(DESCRIPTION_ROOT)
}

/// 从描述中提取 `<Feature>` 字段（第一个 `|` 之后、第二个 `|` 之前）。
pub fn feature_of(description: &str) -> Option<&str> {
    let rest = description.strip_prefix(DESCRIPTION_ROOT)?;
    let (feature, payload) = rest.split_once('|')?;
    if feature.is_empty() || payload.is_empty() {
        return None;
    }
    Some(feature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_description() {
        let desc = filter_description("Block", "C:\\Tools\\a.exe");
        assert_eq!(desc, "AppGuard|1|Block|C:\\Tools\\a.exe");
        assert!(is_our_description(&desc));
        assert_eq!(feature_of(&desc), Some("Block"));
        assert!(!is_our_description("Other|1|Block|x"));
        assert_eq!(feature_of("AppGuard|1|NoPayload"), None);
        assert_eq!(display_name("Block"), "AppGuard_Block");
        assert_eq!(description_prefix("Block"), "AppGuard|1|Block|");
    }

    #[test]
    fn feature_of_rejects_empty_segments_and_foreign_formats() {
        assert_eq!(feature_of(""), None);
        assert_eq!(feature_of("AppGuard|1|"), None);
        assert_eq!(feature_of("AppGuard|1||payload"), None);
        assert_eq!(feature_of("AppGuard|1|Block|"), None);
        assert_eq!(feature_of("AppGuard|2|Block|x"), None);
        assert_eq!(feature_of("Other|1|Block|x"), None);
        assert_eq!(feature_of("AppGuard|1|Block|payload|extra"), Some("Block"));
        assert!(is_our_description("AppGuard|1|Block"));
        assert_eq!(feature_of("AppGuard|1|Block"), None);
        assert!(!is_our_description(""));
    }
}
