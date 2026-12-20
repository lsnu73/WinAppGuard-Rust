//! 规则 DTO 与请求/响应结构（IPC 线格式，camelCase）。

use serde::{Deserialize, Serialize};

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleDto {
    pub name: String,
    /// `program`、`ip` 或 `policy`。
    pub kind: String,
    /// 程序完整路径或 IP 地址；策略规则可为空。
    pub value: String,
    /// `block` 或 `allow`。
    pub action: String,
    pub expiry: String,
    pub scope: String,
    pub group: String,
    pub enabled: bool,
    /// 可选目标 IP：仅对该远端 IP 生效（allow 表示只允许该目标，block 表示仅阻止该目标）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    /// 策略规则选中的程序路径；`all_programs=true` 时为空表示所有软件。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<String>,
    /// 策略规则是否对所有软件生效。
    #[serde(default, skip_serializing_if = "is_false")]
    pub all_programs: bool,
    /// 策略规则允许/阻止访问的远端 IP 列表；空表示不限制。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ips: Vec<String>,
    /// 策略规则从目标 IP 中排除的远端 IP 列表。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_ips: Vec<String>,
    /// 策略规则的协议/端口作用范围列表（编码如 `tcp-443-443`）；空表示不限制。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// 策略规则方向：`outbound`、`inbound` 或 `both`。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub direction: String,
    /// 规则注释。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleConflictDto {
    pub allow_rule: String,
    pub block_rule: String,
    /// 发生冲突的方向：`outbound` 或 `inbound`。
    pub direction: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesView {
    pub rules: Vec<RuleDto>,
    pub revision: u64,
    #[serde(default)]
    pub conflicts: Vec<RuleConflictDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleWriteResult {
    pub affected: usize,
    #[serde(default)]
    pub skipped: usize,
    #[serde(default)]
    pub failed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleAddRequest {
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub expiry: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    /// 可选目标 IP：仅对该远端 IP 生效。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleDeleteRequest {
    #[serde(default)]
    pub rule_name: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleDeleteForProgramRequest {
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleDeleteForGroupRequest {
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleClearRequest {
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleImportRequest {
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub json: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetGroupRequest {
    #[serde(default)]
    pub rule_name: String,
    #[serde(default)]
    pub group: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleExportRequest {
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleExportResult {
    pub json: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleFolderRequest {
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub expiry: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePolicyRequest {
    /// 编辑已有策略规则时传入旧规则名；改名后原子替换旧规则。
    #[serde(default)]
    pub replace_name: Option<String>,
    /// 自定义规则名；留空使用自动生成名称。
    #[serde(default)]
    pub name: Option<String>,
    /// 规则注释。
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub all_programs: bool,
    #[serde(default)]
    pub programs: Vec<String>,
    #[serde(default)]
    pub remote_ips: Vec<String>,
    #[serde(default)]
    pub exclude_ips: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub expiry: Option<String>,
    #[serde(default)]
    pub group: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetEnabledRequest {
    #[serde(default)]
    pub rule_name: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StrictCommandRequest {
    #[serde(default)]
    pub enable: Option<bool>,
    #[serde(default)]
    pub lockdown_seconds: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StrictStatusResult {
    pub strict_mode_active: bool,
    pub permitted_count: usize,
    pub lockdown_active: bool,
    pub lockdown_remaining_seconds: u64,
    pub message: String,
}
