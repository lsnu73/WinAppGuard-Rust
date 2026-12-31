//! P1 规则模型：程序/IP/文件夹规则、分组、限时到期、导入导出与严格模式放行计划。
//! 纯逻辑 + 现有 WFP 路径校验，不直接操作 WFP 会话。

pub mod conflicts;
pub mod expiry;
pub mod export;
pub mod folder;
pub mod model;
pub mod naming;
pub mod scope;
pub mod strict;

pub use conflicts::detect_conflicts;
pub use expiry::RuleExpiry;
pub use export::{
    build_export_document, parse_export_document, serialize_export, RuleExportDocument,
    RuleExportEntry, FORMAT_NAME, FORMAT_VERSION, MAX_BYTES, MAX_RULES,
};
pub use folder::{scan_folder_exe, MAX_FOLDER_RULES};
pub use model::{
    normalize_group, normalize_rule_comment, normalize_rule_name, paths_equal,
    program_path_exists_and_is_exe, BatchOutcome, InvalidProgramPrune, Rule, RuleAction, RuleBook,
    RuleDirection, RuleError, RuleKind, MAX_POLICY_FILTERS, MAX_POLICY_IPS, MAX_POLICY_PROGRAMS,
    MAX_POLICY_SCOPES,
};
pub use naming::{
    build_ip_rule_name, build_policy_rule_name, build_program_rule_name,
    build_program_rule_name_target, RULE_PREFIX,
};
pub use scope::{parse_scope_list, RuleProtocol, RuleScope};
pub use strict::{plan_strict_entries, plan_strict_permitted, StrictAllowEntry};
