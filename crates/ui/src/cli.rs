//! `ui` 命令行接口：纯解析 + 执行（只读查询走 `PipeClient`，写/提醒命令走提权通道）。

use crate::elevation;
use crate::i18n::Lang;
use crate::ProtectedBootInfo;
use contracts::commands as cmd;
use contracts::{
    AuditQueryResult, DnsQueryResult, IdsView, IncidentsView, NetworkDetectionView, NetworkRequest,
    PipeClient, RuleDto, RulesView, StatusPayload, NETWORK_RULE_CATEGORIES, PROTOCOL_VERSION,
};
use corelib::{AppPaths, ProcessPathCache};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;

mod client;
mod doctor;
mod execute;
mod format;
#[cfg(test)]
mod tests;
pub(crate) use self::client::*;
pub(crate) use self::doctor::*;
pub(crate) use self::execute::*;
pub(crate) use self::format::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Table,
    Json,
    Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LangChoice {
    Zh,
    En,
    Auto,
}

impl LangChoice {
    pub fn resolve(self) -> Lang {
        match self {
            LangChoice::Zh => Lang::Zh,
            LangChoice::En => Lang::En,
            LangChoice::Auto => {
                let env = std::env::var("LC_ALL")
                    .or_else(|_| std::env::var("LANG"))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if env.starts_with("en") {
                    Lang::En
                } else {
                    Lang::Zh
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvKind {
    Audit,
    Dns,
    Connections,
    NetworkAlerts,
    IdsAlerts,
}

impl CsvKind {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "audit" => Some(CsvKind::Audit),
            "dns" => Some(CsvKind::Dns),
            "connections" => Some(CsvKind::Connections),
            "network-alerts" => Some(CsvKind::NetworkAlerts),
            "ids-alerts" => Some(CsvKind::IdsAlerts),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    pub format: OutputFormat,
    pub lang: LangChoice,
    pub quiet: bool,
    pub dry_run: bool,
    pub yes: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            format: OutputFormat::Table,
            lang: LangChoice::Zh,
            quiet: false,
            dry_run: false,
            yes: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Status,
    ServiceStatus,
    ListRules {
        action: Option<String>,
    },
    ListBlocked,
    Block {
        target: String,
        minutes: Option<u32>,
        until_reboot: bool,
    },
    Unblock {
        target: String,
        name: bool,
        require_match: bool,
    },
    UnblockAll,
    ExportRules {
        file: String,
        action: Option<String>,
    },
    ImportRules {
        file: String,
        action: String,
    },
    NetworkStatus,
    NetworkAlerts {
        limit: Option<usize>,
        unread: bool,
    },
    NetworkAck {
        alert_id: String,
    },
    NetworkClear,
    NetworkBlock {
        alert_id: String,
        scope: String,
        minutes: u32,
    },
    NetworkUnblock {
        block_id: String,
    },
    NetworkUnblockAll,
    NetworkSetAdapter {
        adapter: String,
    },
    NetworkSetCategories {
        categories: Vec<String>,
    },
    AuditTail {
        limit: Option<usize>,
    },
    Connections {
        limit: Option<usize>,
    },
    Dns {
        limit: Option<usize>,
    },
    IdsAlerts {
        limit: Option<usize>,
    },
    Doctor,
    DiagnosticBundle {
        dir: Option<String>,
    },
    ExportCsv {
        kind: CsvKind,
        file: String,
    },
    LogPath,
}

impl CliCommand {
    pub fn name(&self) -> &'static str {
        match self {
            CliCommand::Status => "status",
            CliCommand::ServiceStatus => "service-status",
            CliCommand::ListRules { .. } => "list-rules",
            CliCommand::ListBlocked => "list-blocked",
            CliCommand::Block { .. } => "block",
            CliCommand::Unblock { .. } => "unblock",
            CliCommand::UnblockAll => "unblock-all",
            CliCommand::ExportRules { .. } => "export-rules",
            CliCommand::ImportRules { .. } => "import-rules",
            CliCommand::NetworkStatus => "network-status",
            CliCommand::NetworkAlerts { .. } => "network-alerts",
            CliCommand::NetworkAck { .. } => "network-ack",
            CliCommand::NetworkClear => "network-clear",
            CliCommand::NetworkBlock { .. } => "network-block",
            CliCommand::NetworkUnblock { .. } => "network-unblock",
            CliCommand::NetworkUnblockAll => "network-unblock-all",
            CliCommand::NetworkSetAdapter { .. } => "network-set-adapter",
            CliCommand::NetworkSetCategories { .. } => "network-set-categories",
            CliCommand::AuditTail { .. } => "audit-tail",
            CliCommand::Connections { .. } => "connections",
            CliCommand::Dns { .. } => "dns",
            CliCommand::IdsAlerts { .. } => "ids-alerts",
            CliCommand::Doctor => "doctor",
            CliCommand::DiagnosticBundle { .. } => "diagnostic-bundle",
            CliCommand::ExportCsv { .. } => "export-csv",
            CliCommand::LogPath => "log-path",
        }
    }

    /// 批量或不可逆命令在非 dry-run 时必须显式 `--yes`。
    fn requires_yes(&self) -> bool {
        match self {
            CliCommand::UnblockAll
            | CliCommand::NetworkClear
            | CliCommand::NetworkBlock { .. }
            | CliCommand::NetworkUnblockAll
            | CliCommand::ImportRules { .. } => true,
            CliCommand::Block { target, .. } => target.starts_with('@'),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    UnknownOption(String),
    UnexpectedArgument(String),
    MissingCommand,
    MissingValue(String),
    MissingRequired(String),
    InvalidValue {
        flag: String,
        value: String,
        expected: &'static str,
    },
    Conflict(String),
    ConfirmationRequired(String),
}

impl ParseError {
    pub fn exit_code(&self) -> i32 {
        match self {
            ParseError::UnknownOption(_) => 2,
            _ => 1,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            ParseError::UnknownOption(_) => "unknown_option",
            ParseError::UnexpectedArgument(_) => "unexpected_argument",
            ParseError::MissingCommand => "missing_command",
            ParseError::MissingValue(_) => "missing_value",
            ParseError::MissingRequired(_) => "missing_required",
            ParseError::InvalidValue { .. } => "invalid_value",
            ParseError::Conflict(_) => "conflicting_options",
            ParseError::ConfirmationRequired(_) => "confirmation_required",
        }
    }

    pub fn message(&self, lang: Lang) -> String {
        match self {
            ParseError::UnknownOption(flag) => {
                format!("{}: {flag}", lang.pick("未知参数", "Unknown option"))
            }
            ParseError::UnexpectedArgument(arg) => {
                format!("{}: {arg}", lang.pick("意外的参数", "Unexpected argument"))
            }
            ParseError::MissingCommand => lang
                .pick(
                    "缺少命令参数（使用 --help 查看用法）",
                    "Missing command (use --help)",
                )
                .to_string(),
            ParseError::MissingValue(flag) => {
                format!("{}{flag}", lang.pick("缺少参数值: ", "Missing value for "))
            }
            ParseError::MissingRequired(item) => {
                format!("{item}{}", lang.pick(" 为必填项", " is required"))
            }
            ParseError::InvalidValue {
                flag,
                value,
                expected,
            } => {
                if lang == Lang::Zh {
                    format!("参数 {flag} 的值 {value} 无效（期望 {expected}）")
                } else {
                    format!("Invalid value {value} for {flag} (expected {expected})")
                }
            }
            ParseError::Conflict(detail) => {
                format!("{}: {detail}", lang.pick("参数冲突", "Conflicting options"))
            }
            ParseError::ConfirmationRequired(command) => {
                if lang == Lang::Zh {
                    format!("命令 {command} 需要 --yes 确认（或使用 --dry-run 预览）")
                } else {
                    format!("Command {command} requires --yes (or use --dry-run to preview)")
                }
            }
        }
    }
}

#[derive(Debug, Default)]
struct RawArgs {
    command: Option<&'static str>,
    target: Option<String>,
    file: Option<String>,
    id: Option<String>,
    action: Option<String>,
    minutes: Option<u32>,
    scope: Option<String>,
    limit: Option<usize>,
    adapter: Option<String>,
    categories: Option<Vec<String>>,
    dir: Option<String>,
    csv_kind: Option<CsvKind>,
    csv_file: Option<String>,
    name: bool,
    require_match: bool,
    until_reboot: bool,
    unread: bool,
}

fn set_command(raw: &mut RawArgs, name: &'static str) -> Result<(), ParseError> {
    if let Some(existing) = raw.command {
        if existing != name {
            return Err(ParseError::Conflict(format!("{existing} / {name}")));
        }
        return Err(ParseError::Conflict(name.to_string()));
    }
    raw.command = Some(name);
    Ok(())
}

fn next_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, ParseError> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| ParseError::MissingValue(flag.to_string()))
}

fn parse_action(flag: &str, value: &str) -> Result<String, ParseError> {
    match value {
        "block" | "allow" => Ok(value.to_string()),
        _ => Err(ParseError::InvalidValue {
            flag: flag.to_string(),
            value: value.to_string(),
            expected: "block|allow",
        }),
    }
}

fn parse_limit(flag: &str, value: &str) -> Result<usize, ParseError> {
    value
        .parse::<usize>()
        .map_err(|_| ParseError::InvalidValue {
            flag: flag.to_string(),
            value: value.to_string(),
            expected: "正整数",
        })
}

fn parse_minutes(flag: &str, value: &str) -> Result<u32, ParseError> {
    match value.parse::<u32>() {
        Ok(minutes) if minutes > 0 => Ok(minutes),
        _ => Err(ParseError::InvalidValue {
            flag: flag.to_string(),
            value: value.to_string(),
            expected: "正整数（分钟）",
        }),
    }
}

/// 纯函数解析命令行参数（不含程序名）。
pub fn parse_args(args: &[String]) -> Result<(CliOptions, CliCommand), ParseError> {
    let mut options = CliOptions::default();
    let mut format: Option<OutputFormat> = None;
    let mut json_flag = false;
    let mut raw = RawArgs::default();
    let mut index = 0usize;

    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--json" => json_flag = true,
            "--format" => {
                let value = next_value(args, &mut index, "--format")?;
                format = Some(match value.as_str() {
                    "table" => OutputFormat::Table,
                    "json" => OutputFormat::Json,
                    "csv" => OutputFormat::Csv,
                    _ => {
                        return Err(ParseError::InvalidValue {
                            flag: "--format".to_string(),
                            value,
                            expected: "table|json|csv",
                        })
                    }
                });
            }
            "--lang" => {
                let value = next_value(args, &mut index, "--lang")?;
                options.lang = match value.as_str() {
                    "zh" => LangChoice::Zh,
                    "en" => LangChoice::En,
                    "auto" => LangChoice::Auto,
                    _ => {
                        return Err(ParseError::InvalidValue {
                            flag: "--lang".to_string(),
                            value,
                            expected: "zh|en|auto",
                        })
                    }
                };
            }
            "--quiet" => options.quiet = true,
            "--dry-run" => options.dry_run = true,
            "--yes" => options.yes = true,
            "--status" => set_command(&mut raw, "status")?,
            "--service-status" => set_command(&mut raw, "service-status")?,
            "--list-rules" => set_command(&mut raw, "list-rules")?,
            "--list-blocked" => set_command(&mut raw, "list-blocked")?,
            "--block" => {
                set_command(&mut raw, "block")?;
                raw.target = Some(next_value(args, &mut index, "--block")?);
            }
            "--unblock" => {
                set_command(&mut raw, "unblock")?;
                raw.target = Some(next_value(args, &mut index, "--unblock")?);
            }
            "--unblock-all" => set_command(&mut raw, "unblock-all")?,
            "--export-rules" => {
                set_command(&mut raw, "export-rules")?;
                raw.file = Some(next_value(args, &mut index, "--export-rules")?);
            }
            "--import-rules" => {
                set_command(&mut raw, "import-rules")?;
                raw.file = Some(next_value(args, &mut index, "--import-rules")?);
            }
            "--network-status" => set_command(&mut raw, "network-status")?,
            "--network-alerts" => set_command(&mut raw, "network-alerts")?,
            "--network-ack" => {
                set_command(&mut raw, "network-ack")?;
                raw.id = Some(next_value(args, &mut index, "--network-ack")?);
            }
            "--network-clear" => set_command(&mut raw, "network-clear")?,
            "--network-block" => {
                set_command(&mut raw, "network-block")?;
                raw.id = Some(next_value(args, &mut index, "--network-block")?);
            }
            "--network-unblock" => {
                set_command(&mut raw, "network-unblock")?;
                raw.id = Some(next_value(args, &mut index, "--network-unblock")?);
            }
            "--network-unblock-all" => set_command(&mut raw, "network-unblock-all")?,
            "--network-set-adapter" => {
                set_command(&mut raw, "network-set-adapter")?;
                raw.adapter = Some(next_value(args, &mut index, "--network-set-adapter")?);
            }
            "--network-set-categories" => {
                set_command(&mut raw, "network-set-categories")?;
                let value = next_value(args, &mut index, "--network-set-categories")?;
                let mut categories: Vec<String> = Vec::new();
                for token in value.split(',') {
                    let item = token.trim();
                    if item.is_empty() {
                        continue;
                    }
                    if !NETWORK_RULE_CATEGORIES
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(item))
                    {
                        return Err(ParseError::InvalidValue {
                            flag: "--network-set-categories".to_string(),
                            value: item.to_string(),
                            expected: "malware,exploit,dns,ja3,coinminer,phishing,web_client,other",
                        });
                    }
                    let lower = item.to_ascii_lowercase();
                    if !categories.iter().any(|existing| existing == &lower) {
                        categories.push(lower);
                    }
                }
                if categories.is_empty() {
                    return Err(ParseError::InvalidValue {
                        flag: "--network-set-categories".to_string(),
                        value,
                        expected: "至少一个分类",
                    });
                }
                raw.categories = Some(categories);
            }
            "--audit-tail" => set_command(&mut raw, "audit-tail")?,
            "--connections" => set_command(&mut raw, "connections")?,
            "--dns" => set_command(&mut raw, "dns")?,
            "--ids-alerts" => set_command(&mut raw, "ids-alerts")?,
            "--doctor" => set_command(&mut raw, "doctor")?,
            "--diagnostic-bundle" => {
                set_command(&mut raw, "diagnostic-bundle")?;
                if let Some(next) = args.get(index + 1) {
                    if !next.starts_with('-') {
                        raw.dir = Some(next.clone());
                        index += 1;
                    }
                }
            }
            "--export-csv" => {
                set_command(&mut raw, "export-csv")?;
                let kind_value = next_value(args, &mut index, "--export-csv")?;
                let kind = CsvKind::parse(&kind_value).ok_or_else(|| ParseError::InvalidValue {
                    flag: "--export-csv".to_string(),
                    value: kind_value,
                    expected: "audit|dns|connections|network-alerts|ids-alerts",
                })?;
                raw.csv_kind = Some(kind);
                raw.csv_file = Some(next_value(args, &mut index, "--export-csv")?);
            }
            "--log-path" => set_command(&mut raw, "log-path")?,
            "--action" => {
                let value = next_value(args, &mut index, "--action")?;
                raw.action = Some(parse_action("--action", &value)?);
            }
            "--limit" => {
                let value = next_value(args, &mut index, "--limit")?;
                raw.limit = Some(parse_limit("--limit", &value)?);
            }
            "--minutes" => {
                let value = next_value(args, &mut index, "--minutes")?;
                raw.minutes = Some(parse_minutes("--minutes", &value)?);
            }
            "--scope" => {
                let value = next_value(args, &mut index, "--scope")?;
                match value.as_str() {
                    "ip-port" | "ip" | "connection" => raw.scope = Some(value),
                    _ => {
                        return Err(ParseError::InvalidValue {
                            flag: "--scope".to_string(),
                            value,
                            expected: "ip-port|ip|connection",
                        })
                    }
                }
            }
            "--name" => raw.name = true,
            "--require-match" => raw.require_match = true,
            "--until-reboot" => raw.until_reboot = true,
            "--unread" => raw.unread = true,
            other if other.starts_with('-') => {
                return Err(ParseError::UnknownOption(other.to_string()));
            }
            other => return Err(ParseError::UnexpectedArgument(other.to_string())),
        }
        index += 1;
    }

    if let Some(fmt) = format {
        if json_flag && fmt != OutputFormat::Json {
            return Err(ParseError::Conflict("--json / --format".to_string()));
        }
        options.format = if json_flag { OutputFormat::Json } else { fmt };
    } else if json_flag {
        options.format = OutputFormat::Json;
    }

    let command = build_command(&raw)?;
    if !options.dry_run && command.requires_yes() && !options.yes {
        return Err(ParseError::ConfirmationRequired(command.name().to_string()));
    }
    Ok((options, command))
}

fn build_command(raw: &RawArgs) -> Result<CliCommand, ParseError> {
    let name = raw.command.ok_or(ParseError::MissingCommand)?;
    let command =
        match name {
            "status" => CliCommand::Status,
            "service-status" => CliCommand::ServiceStatus,
            "list-rules" => CliCommand::ListRules {
                action: raw.action.clone(),
            },
            "list-blocked" => CliCommand::ListBlocked,
            "block" => {
                let target = raw
                    .target
                    .clone()
                    .ok_or_else(|| ParseError::MissingRequired("--block <路径>".to_string()))?;
                if raw.until_reboot && raw.minutes.is_some() {
                    return Err(ParseError::Conflict(
                        "--minutes / --until-reboot".to_string(),
                    ));
                }
                CliCommand::Block {
                    target,
                    minutes: raw.minutes,
                    until_reboot: raw.until_reboot,
                }
            }
            "unblock" => CliCommand::Unblock {
                target: raw
                    .target
                    .clone()
                    .ok_or_else(|| ParseError::MissingRequired("--unblock <路径>".to_string()))?,
                name: raw.name,
                require_match: raw.require_match,
            },
            "unblock-all" => CliCommand::UnblockAll,
            "export-rules" => CliCommand::ExportRules {
                file: raw.file.clone().ok_or_else(|| {
                    ParseError::MissingRequired("--export-rules <文件>".to_string())
                })?,
                action: raw.action.clone(),
            },
            "import-rules" => {
                let file = raw.file.clone().ok_or_else(|| {
                    ParseError::MissingRequired("--import-rules <文件>".to_string())
                })?;
                let action = raw.action.clone().ok_or_else(|| {
                    ParseError::MissingRequired(
                        "--import-rules <文件> --action block|allow".to_string(),
                    )
                })?;
                CliCommand::ImportRules { file, action }
            }
            "network-status" => CliCommand::NetworkStatus,
            "network-alerts" => CliCommand::NetworkAlerts {
                limit: raw.limit,
                unread: raw.unread,
            },
            "network-ack" => CliCommand::NetworkAck {
                alert_id: raw
                    .id
                    .clone()
                    .ok_or_else(|| ParseError::MissingRequired("--network-ack <id>".to_string()))?,
            },
            "network-clear" => CliCommand::NetworkClear,
            "network-block" => CliCommand::NetworkBlock {
                alert_id: raw.id.clone().ok_or_else(|| {
                    ParseError::MissingRequired("--network-block <alert-id>".to_string())
                })?,
                scope: raw.scope.clone().unwrap_or_else(|| "ip-port".to_string()),
                minutes: raw.minutes.unwrap_or(10),
            },
            "network-unblock" => CliCommand::NetworkUnblock {
                block_id: raw.id.clone().ok_or_else(|| {
                    ParseError::MissingRequired("--network-unblock <block-id>".to_string())
                })?,
            },
            "network-unblock-all" => CliCommand::NetworkUnblockAll,
            "network-set-adapter" => CliCommand::NetworkSetAdapter {
                adapter: raw.adapter.clone().ok_or_else(|| {
                    ParseError::MissingRequired("--network-set-adapter auto|<id>".to_string())
                })?,
            },
            "network-set-categories" => CliCommand::NetworkSetCategories {
                categories: raw.categories.clone().ok_or_else(|| {
                    ParseError::MissingRequired("--network-set-categories a,b,c".to_string())
                })?,
            },
            "audit-tail" => CliCommand::AuditTail { limit: raw.limit },
            "connections" => CliCommand::Connections { limit: raw.limit },
            "dns" => CliCommand::Dns { limit: raw.limit },
            "ids-alerts" => CliCommand::IdsAlerts { limit: raw.limit },
            "doctor" => CliCommand::Doctor,
            "diagnostic-bundle" => CliCommand::DiagnosticBundle {
                dir: raw.dir.clone(),
            },
            "export-csv" => CliCommand::ExportCsv {
                kind: raw.csv_kind.ok_or_else(|| {
                    ParseError::MissingRequired("--export-csv <kind> <文件>".to_string())
                })?,
                file: raw.csv_file.clone().ok_or_else(|| {
                    ParseError::MissingRequired("--export-csv <kind> <文件>".to_string())
                })?,
            },
            "log-path" => CliCommand::LogPath,
            _ => return Err(ParseError::MissingCommand),
        };
    Ok(command)
}

pub fn usage_text_lang(lang: Lang) -> String {
    let version = env!("CARGO_PKG_VERSION");
    if lang == Lang::En {
        return format!(
            "WinAppGuard UI {version}
Usage: ui [options]
  (no args)                     Start the egui window (requests UAC elevation once)
  --autostart                   Launched by autostart (hidden tray, stays unelevated)
  --check                       Headless self-check (paths, fonts, protected mode, service, TCP scan)
  --version                     Show version
  --help                        Show this help

Query commands:
  --status                      Service and local status summary
  --service-status              Service status
  --list-rules [--action block|allow]   List rules
  --list-blocked                List block rules
  --network-status              Network detection status
  --network-alerts [--limit N] [--unread] Network detection alerts
  --audit-tail [--limit N]      Recent audit events
  --connections [--limit N]     Local TCP connections
  --dns [--limit N]             Recent DNS records
  --ids-alerts [--limit N]      IDS alerts
  --doctor                      Diagnostics (never triggers UAC)
  --diagnostic-bundle [dir]     Create a diagnostic bundle
  --export-csv <audit|dns|connections|network-alerts|ids-alerts> <file>  Export CSV
  --log-path                    Print the service log directory

Write commands (elevated command path):
  --block <path|@file> [--minutes N | --until-reboot]
  --unblock <path|rule-name|@file> [--name] [--require-match]
  --unblock-all --yes
  --export-rules <file> [--action block|allow] [--yes]
  --import-rules <file> --action block|allow [--dry-run] [--yes]
  --network-ack <id>
  --network-clear --yes
  --network-block <alert-id> [--scope ip-port|ip|connection] [--minutes N] --yes
  --network-unblock <block-id>
  --network-unblock-all --yes
  --network-set-adapter auto|<id>
  --network-set-categories a,b,c

Global options:
  --json                        Same as --format json
  --format table|json|csv       Output format
  --lang zh|en|auto             Human output language (default zh)
  --quiet                       Suppress success output
  --dry-run                     Preview without executing
  --yes                         Confirm batch/irreversible operations
"
        );
    }
    format!(
        "WinAppGuard 界面 {version}
用法: ui [选项]
  (无参数)                     启动 egui 界面（启动时请求一次 UAC 提权）
  --autostart                  由开机自启拉起（隐藏托盘、保持普通权限）
  --check                      无窗口自检（路径、字体、受保护模式、服务连通性、TCP 扫描）
  --version                    显示版本
  --help                       显示本帮助

查询命令:
  --status                     服务与本地状态摘要
  --service-status             服务状态
  --list-rules [--action block|allow]   列出规则
  --list-blocked               列出黑名单规则
  --network-status             网络检测状态
  --network-alerts [--limit N] [--unread] 网络检测告警
  --audit-tail [--limit N]     最近审计记录
  --connections [--limit N]    本机 TCP 连接
  --dns [--limit N]            最近 DNS 记录
  --ids-alerts [--limit N]     IDS 告警
  --doctor                     诊断检查（不触发 UAC）
  --diagnostic-bundle [目录]   生成诊断包（默认 LOCALAPPDATA\\WinAppGuard\\diagnostics）
  --export-csv <audit|dns|connections|network-alerts|ids-alerts> <文件>  导出 CSV
  --log-path                   打印服务日志目录

写命令（经提权通道）:
  --block <路径|@文件> [--minutes N | --until-reboot]
  --unblock <路径|规则名|@文件> [--name] [--require-match]
  --unblock-all --yes
  --export-rules <文件> [--action block|allow] [--yes]
  --import-rules <文件> --action block|allow [--dry-run] [--yes]
  --network-ack <id>
  --network-clear --yes
  --network-block <alert-id> [--scope ip-port|ip|connection] [--minutes N] --yes
  --network-unblock <block-id>
  --network-unblock-all --yes
  --network-set-adapter auto|<id>
  --network-set-categories a,b,c

全局选项:
  --json                       等价于 --format json
  --format table|json|csv      输出格式
  --lang zh|en|auto            人读输出语言（默认 zh）
  --quiet                      静默成功输出
  --dry-run                    仅预览不执行
  --yes                        确认批量/不可逆操作
"
    )
}

pub fn lang_hint(args: &[String]) -> Lang {
    let mut index = 0usize;
    while index < args.len() {
        if args[index] == "--lang" {
            if let Some(value) = args.get(index + 1) {
                let choice = match value.as_str() {
                    "en" => LangChoice::En,
                    "auto" => LangChoice::Auto,
                    _ => LangChoice::Zh,
                };
                return choice.resolve();
            }
        }
        index += 1;
    }
    Lang::Zh
}

fn detect_json_hint(args: &[String]) -> bool {
    let mut index = 0usize;
    while index < args.len() {
        if args[index] == "--json" {
            return true;
        }
        if args[index] == "--format" {
            if let Some(value) = args.get(index + 1) {
                if value == "json" {
                    return true;
                }
            }
            index += 1;
        }
        index += 1;
    }
    false
}

fn output_error(as_json: bool, code: &str, message: &str) {
    if as_json {
        println!(
            "{}",
            json!({
                "schemaVersion": 1,
                "ok": false,
                "error": {"code": code, "message": message},
            })
        );
    } else {
        eprintln!("{message}");
    }
}

pub fn run(args: &[String], paths: &AppPaths, protected: &ProtectedBootInfo) -> i32 {
    let hint_lang = lang_hint(args);
    let hint_json = detect_json_hint(args);
    let (options, command) = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            output_error(hint_json, err.code(), &err.message(hint_lang));
            return err.exit_code();
        }
    };
    let lang = options.lang.resolve();
    if options.format == OutputFormat::Csv && csv_headers_for_command(&command).is_none() {
        let message = pick(
            lang,
            "该命令不支持 CSV 输出",
            "This command does not support CSV output",
        );
        output_error(false, "unsupported_format", &message);
        return 1;
    }
    match execute(&command, &options, lang, paths, protected) {
        Ok((data, human)) => {
            match options.format {
                OutputFormat::Json => {
                    println!("{}", json!({"schemaVersion": 1, "ok": true, "data": data}));
                }
                OutputFormat::Csv => {
                    let headers = csv_headers_for_command(&command).unwrap_or(&[]);
                    match csv_from_json_objects(&data, headers) {
                        Ok(csv) => print!("{csv}"),
                        Err(err) => {
                            output_error(false, "csv_error", &err);
                            return 1;
                        }
                    }
                }
                OutputFormat::Table => {
                    if !options.quiet && !human.is_empty() {
                        println!("{human}");
                    }
                }
            }
            0
        }
        Err(failure) => {
            output_error(
                options.format == OutputFormat::Json,
                &failure.code,
                &failure.message,
            );
            failure.exit
        }
    }
}

// __TESTS__
