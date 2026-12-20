use serde::{Deserialize, Serialize};

/// 健康度总控允许直接切换的功能（与模块名一致）。
pub const TOGGLEABLE_FEATURES: [&str; 10] = [
    "audit",
    "dns",
    "dns-monitor",
    "traffic",
    "antiscan",
    "lan",
    "first-request-guard",
    "ids",
    "network",
    "incidents",
];

pub fn is_toggleable_feature(name: &str) -> bool {
    TOGGLEABLE_FEATURES.iter().any(|feature| *feature == name)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeatureSwitchRequest {
    pub feature: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeatureSwitchResult {
    pub feature: String,
    pub enabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggleable_feature_names_match_module_names() {
        assert!(is_toggleable_feature("ids"));
        assert!(is_toggleable_feature("first-request-guard"));
        assert!(!is_toggleable_feature("storage"));
        assert!(!is_toggleable_feature(""));
        assert_eq!(TOGGLEABLE_FEATURES.len(), 10);
    }

    #[test]
    fn feature_switch_roundtrip_camel_case() {
        let req: FeatureSwitchRequest =
            serde_json::from_str(r#"{"feature":"ids","enabled":false}"#).unwrap();
        assert_eq!(req.feature, "ids");
        assert!(!req.enabled);
        let result = FeatureSwitchResult {
            feature: "ids".to_string(),
            enabled: false,
        };
        let back: FeatureSwitchResult =
            serde_json::from_str(&serde_json::to_string(&result).unwrap()).unwrap();
        assert_eq!(back, result);
    }
}
