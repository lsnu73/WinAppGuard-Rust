use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FirstRequestPromptDto {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub time_unix_ms: i64,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: String,
    #[serde(default)]
    pub remote_address: String,
    #[serde(default)]
    pub remote_port: u32,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub decision_target: Option<String>,
    #[serde(default)]
    pub decided_unix_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FirstRequestPromptView {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub pending: Vec<FirstRequestPromptDto>,
    #[serde(default)]
    pub history: Vec<FirstRequestPromptDto>,
    #[serde(default)]
    pub baseline_count: usize,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FirstRequestPromptConfigureRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub allow_lan: Option<bool>,
    #[serde(default)]
    pub reset_baseline: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FirstRequestPromptDecisionRequest {
    #[serde(default)]
    pub prompt_id: String,
    /// allow / block / allow_target / ignore
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub target_ip: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_dtos_roundtrip_camel_case() {
        let req: FirstRequestPromptDecisionRequest = serde_json::from_str(
            r#"{"promptId":"p1","action":"allow_target","targetIp":"1.2.3.4"}"#,
        )
        .unwrap();
        assert_eq!(req.prompt_id, "p1");
        assert_eq!(req.target_ip.as_deref(), Some("1.2.3.4"));
        let view = FirstRequestPromptView {
            enabled: true,
            active: true,
            allow_lan: true,
            pending: vec![FirstRequestPromptDto::default()],
            ..Default::default()
        };
        let back: FirstRequestPromptView =
            serde_json::from_str(&serde_json::to_string(&view).unwrap()).unwrap();
        assert_eq!(back, view);
        let legacy: FirstRequestPromptView =
            serde_json::from_str(r#"{"enabled":true,"active":false}"#).unwrap();
        assert!(!legacy.allow_lan);
        let configure: FirstRequestPromptConfigureRequest =
            serde_json::from_str(r#"{"enabled":false,"allowLan":true}"#).unwrap();
        assert_eq!(configure.enabled, Some(false));
        assert_eq!(configure.allow_lan, Some(true));
    }
}
