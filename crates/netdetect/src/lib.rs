//! P7 网络被动检测纯领域逻辑：eve.json 解析、规则分类与 Suricata 配置辅助。

mod block;
mod eve;
mod rules;

pub use block::validate_network_block;
pub use eve::{parse_eve_line, read_eve_new, rule_category_for, EveAlertRecord, EveReadResult};
pub use rules::{
    append_dataset_rules, build_rules_plan, build_threatfox_dataset_rules, count_rules,
    install_rules_source, normalize_enabled_categories, render_suricata_yaml,
    rule_category_for_source_name, write_active_rules, RulesPlan,
};

#[derive(Debug, thiserror::Error)]
pub enum NetDetectError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("no rule files: {0}")]
    NoRuleFiles(String),
    #[error("missing rules file: {0}")]
    MissingRules(String),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("archive error: {0}")]
    Archive(String),
}
