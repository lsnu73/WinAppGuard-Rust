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
  (no args)                     Start the egui window
  --autostart                   Launched by autostart (same as no args)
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
  (无参数)                     启动 egui 界面
  --autostart                  由开机自启拉起（与无参数相同）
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

#[derive(Debug, Clone)]
struct CliFailure {
    exit: i32,
    code: String,
    message: String,
}

impl CliFailure {
    fn new(exit: i32, code: &str, message: impl Into<String>) -> Self {
        Self {
            exit,
            code: code.to_string(),
            message: message.into(),
        }
    }
}

fn pick(lang: Lang, zh: &'static str, en: &'static str) -> String {
    lang.pick(zh, en).to_string()
}

fn contains_permission_hint(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "not_elevated",
        "forbidden",
        "unauthorized",
        "permission",
        "denied",
        "elevated",
        "admin",
        "uac",
        "提权",
        "管理员",
        "访问被拒绝",
        "权限",
        "签名",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn contains_not_found_hint(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "not_found",
        "not found",
        "no such",
        "does not exist",
        "未找到",
        "找不到",
        "不存在",
        "没有活动",
        "没有找到",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn failure_from_service(code: Option<&str>, message: String) -> CliFailure {
    let code_lower = code.unwrap_or("").to_ascii_lowercase();
    let exit = if matches!(
        code_lower.as_str(),
        "not_elevated" | "forbidden" | "unauthorized"
    ) || contains_permission_hint(&message)
    {
        3
    } else if code_lower == "not_found" || contains_not_found_hint(&message) {
        4
    } else {
        2
    };
    let code = if !code_lower.is_empty() {
        code_lower
    } else if exit == 3 {
        "permission_denied".to_string()
    } else if exit == 4 {
        "not_found".to_string()
    } else {
        "service_error".to_string()
    };
    CliFailure::new(exit, &code, message)
}

fn failure_from_message(message: String) -> CliFailure {
    if contains_permission_hint(&message) {
        CliFailure::new(3, "permission_denied", message)
    } else if contains_not_found_hint(&message) {
        CliFailure::new(4, "not_found", message)
    } else {
        CliFailure::new(2, "execution_failed", message)
    }
}

fn failure_from_client(err: contracts::ClientError) -> CliFailure {
    match err {
        contracts::ClientError::Service { code, message } => {
            failure_from_service(Some(&code), message)
        }
        contracts::ClientError::Signing(message) => CliFailure::new(3, "signing_failed", message),
        other => CliFailure::new(2, "service_unavailable", other.to_string()),
    }
}

fn query_value(command: &str, params: Value, timeout_ms: u64) -> Result<Value, CliFailure> {
    let request = contracts::ServiceRequest::new(command, params);
    let response = PipeClient::new()
        .request(&request, std::time::Duration::from_millis(timeout_ms))
        .map_err(failure_from_client)?;
    if !response.ok {
        return Err(failure_from_service(
            response.error_code.as_deref(),
            response
                .message
                .unwrap_or_else(|| "service error".to_string()),
        ));
    }
    Ok(response.data)
}

fn query_typed<T: serde::de::DeserializeOwned>(
    command: &str,
    params: Value,
    timeout_ms: u64,
) -> Result<T, CliFailure> {
    let data = query_value(command, params, timeout_ms)?;
    serde_json::from_value(data).map_err(|err| {
        CliFailure::new(
            2,
            "invalid_payload",
            format!("invalid response payload: {err}"),
        )
    })
}

fn fetch_status(timeout_ms: u64) -> Result<StatusPayload, CliFailure> {
    PipeClient::new()
        .status(std::time::Duration::from_millis(timeout_ms))
        .map_err(failure_from_client)
}

fn json_value<T: Serialize>(value: &T) -> Result<Value, CliFailure> {
    serde_json::to_value(value)
        .map_err(|err| CliFailure::new(2, "serialize_error", err.to_string()))
}

struct WriteStep {
    command: &'static str,
    params: Value,
    label: String,
}

fn run_write_steps(
    opts: &CliOptions,
    lang: Lang,
    steps: Vec<WriteStep>,
) -> Result<(Value, String), CliFailure> {
    if steps.is_empty() {
        return Ok((
            json!({"completed": 0}),
            pick(lang, "没有需要执行的操作", "Nothing to do"),
        ));
    }
    if opts.dry_run {
        let actions: Vec<Value> = steps
            .iter()
            .map(|step| {
                json!({
                    "command": step.command,
                    "params": step.params,
                    "label": step.label,
                })
            })
            .collect();
        let mut human = format!(
            "{}\n",
            lang.pick(
                "预览（dry-run，不会执行）:",
                "Preview (dry-run, not executed):"
            )
        );
        for step in &steps {
            human.push_str(&format!(
                "  {} {}\n",
                step.command,
                serde_json::to_string(&step.params).unwrap_or_default()
            ));
        }
        return Ok((json!({"dryRun": true, "actions": actions}), human));
    }
    let mut results = Vec::new();
    let mut human_lines = Vec::new();
    for step in steps {
        let response =
            elevation::send_command(step.command, step.params).map_err(failure_from_message)?;
        if !response.ok {
            return Err(failure_from_service(
                response.error_code.as_deref(),
                response
                    .message
                    .unwrap_or_else(|| "service error".to_string()),
            ));
        }
        human_lines.push(format!("{}: OK", step.label));
        results.push(json!({
            "command": step.command,
            "label": step.label,
            "ok": true,
            "data": response.data,
        }));
    }
    let data = if results.len() == 1 {
        results.remove(0)
    } else {
        json!({"completed": results.len(), "results": results})
    };
    Ok((data, human_lines.join("\n")))
}

fn format_status_human(
    lang: Lang,
    status: &StatusPayload,
    protected: Option<&ProtectedBootInfo>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{}: {} ({})  {}: {}\n",
        pick(lang, "服务", "Service"),
        status.service_name,
        status.service_version,
        pick(lang, "运行时间", "Uptime"),
        format_uptime_ms(status.uptime_ms)
    ));
    out.push_str(&format!(
        "{}: {} ({})  PID: {}\n",
        pick(lang, "协议版本", "Protocol"),
        status.protocol_version,
        if status.protocol_version == PROTOCOL_VERSION {
            "OK"
        } else {
            "MISMATCH"
        },
        status.pid
    ));
    let running = status
        .modules
        .iter()
        .filter(|m| m.state == contracts::ModuleState::Running)
        .count();
    let failed: Vec<&str> = status
        .modules
        .iter()
        .filter(|m| m.state == contracts::ModuleState::Failed)
        .map(|m| m.name.as_str())
        .collect();
    out.push_str(&format!(
        "{}: {}/{} {}  {}\n",
        pick(lang, "模块", "Modules"),
        running,
        status.modules.len(),
        pick(lang, "运行", "running"),
        if failed.is_empty() {
            pick(lang, "无失败", "no failures")
        } else {
            format!("{}: {}", pick(lang, "失败", "failed"), failed.join(", "))
        }
    ));
    out.push_str(&format!(
        "{}: {}  {}: {}  IP: {}  {}: {}  {}: {}\n",
        pick(lang, "阻止规则", "Block rules"),
        status.block_rule_count,
        pick(lang, "允许规则", "Allow rules"),
        status.allow_rule_count,
        status.ip_rule_count,
        pick(lang, "严格模式", "Strict mode"),
        if status.strict_mode_active {
            "on"
        } else {
            "off"
        },
        pick(lang, "锁网", "Lockdown"),
        if status.strict_mode_lockdown_active {
            "on"
        } else {
            "off"
        }
    ));
    out.push_str(&format!(
        "{}: {}  {}: {}  {}: {}  AuthRejections: {}\n",
        pick(lang, "受保护模式", "Protected mode"),
        if status.protected_mode { "on" } else { "off" },
        "OwnerSid",
        status.owner_sid.as_deref().unwrap_or("-"),
        "KeyFingerprint",
        status.key_fingerprint.as_deref().unwrap_or("-"),
        status.auth_rejections
    ));
    out.push_str(&format!(
        "IDS: enabled={} collecting={} alertsNew={}  Network: enabled={} collecting={} alertsNew={}  Incidents: active={}\n",
        status.ids_enabled,
        status.ids_collecting,
        status.ids_alerts_new,
        status.network_detection_enabled,
        status.network_detection_collecting,
        status.network_alerts_new,
        status.incidents_active
    ));
    if let Some(info) = protected {
        out.push_str(&format!(
            "{}: configured={} signer={} {}\n",
            pick(lang, "本地受保护模式", "Local protected mode"),
            info.configured,
            if info.signer_ready {
                "ready"
            } else {
                "unavailable"
            },
            info.error.as_deref().unwrap_or("")
        ));
    }
    out
}

fn format_uptime_ms(ms: u64) -> String {
    let total = ms / 1000;
    format!(
        "{:02}:{:02}:{:02}",
        total / 3600,
        (total % 3600) / 60,
        total % 60
    )
}

fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let mut lines = Vec::new();
    let format_row = |cells: &[String]| -> String {
        let mut line = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index > 0 {
                line.push_str(" | ");
            }
            line.push_str(cell);
            if index + 1 < cells.len() {
                let width = widths.get(index).copied().unwrap_or(0);
                let pad = width.saturating_sub(cell.chars().count());
                line.push_str(&" ".repeat(pad));
            }
        }
        line
    };
    lines.push(format_row(
        &headers.iter().map(|h| (*h).to_string()).collect::<Vec<_>>(),
    ));
    lines.push(
        widths
            .iter()
            .map(|w| "-".repeat(*w))
            .collect::<Vec<_>>()
            .join("-+-"),
    );
    for row in rows {
        lines.push(format_row(row));
    }
    lines.join("\n")
}

/// RFC4180 CSV 字段转义：含逗号、引号、换行时加双引号，内部引号双写。
pub fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

pub fn csv_row(fields: &[String]) -> String {
    fields
        .iter()
        .map(|field| csv_escape(field))
        .collect::<Vec<_>>()
        .join(",")
}

fn json_cell(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(other) => other.to_string(),
    }
}

/// 将 JSON 对象数组按指定列顺序转为 RFC4180 CSV（CRLF 行尾，含表头）。
pub fn csv_from_json_objects(data: &Value, headers: &[&str]) -> Result<String, String> {
    let rows = data
        .as_array()
        .ok_or_else(|| "CSV output requires an array result".to_string())?;
    let mut out = String::new();
    out.push_str(&csv_row(
        &headers.iter().map(|h| (*h).to_string()).collect::<Vec<_>>(),
    ));
    out.push_str("\r\n");
    for row in rows {
        let fields: Vec<String> = headers
            .iter()
            .map(|header| json_cell(row.get(*header)))
            .collect();
        out.push_str(&csv_row(&fields));
        out.push_str("\r\n");
    }
    Ok(out)
}

const RULE_CSV_HEADERS: &[&str] = &[
    "name", "kind", "value", "action", "expiry", "scope", "group", "remoteIp", "enabled",
];
const NETWORK_ALERT_CSV_HEADERS: &[&str] = &[
    "id",
    "timeUnixMs",
    "severity",
    "ruleCategory",
    "category",
    "confidence",
    "signature",
    "protocol",
    "appProto",
    "localAddress",
    "localPort",
    "remoteAddress",
    "remotePort",
    "pid",
    "processName",
    "processPath",
    "evidence",
    "status",
    "blockState",
];
const IDS_ALERT_CSV_HEADERS: &[&str] = &[
    "id",
    "timeUnixMs",
    "severity",
    "ruleId",
    "ruleName",
    "pid",
    "processName",
    "processPath",
    "target",
    "evidence",
    "status",
    "remoteAddress",
    "remotePort",
    "protocol",
];
const AUDIT_CSV_HEADERS: &[&str] = &[
    "timeUnixMs",
    "kind",
    "processPath",
    "processId",
    "remoteAddress",
    "remotePort",
    "protocol",
    "domain",
    "domainIsGuess",
];
const CONNECTION_CSV_HEADERS: &[&str] = &[
    "local",
    "remote",
    "state",
    "pid",
    "processName",
    "processPath",
];
const DNS_CSV_HEADERS: &[&str] = &[
    "timeUnixMs",
    "pid",
    "processPath",
    "processName",
    "queryName",
    "status",
];

fn headers_for_csv_kind(kind: CsvKind) -> &'static [&'static str] {
    match kind {
        CsvKind::Audit => AUDIT_CSV_HEADERS,
        CsvKind::Dns => DNS_CSV_HEADERS,
        CsvKind::Connections => CONNECTION_CSV_HEADERS,
        CsvKind::NetworkAlerts => NETWORK_ALERT_CSV_HEADERS,
        CsvKind::IdsAlerts => IDS_ALERT_CSV_HEADERS,
    }
}

fn csv_headers_for_command(command: &CliCommand) -> Option<&'static [&'static str]> {
    match command {
        CliCommand::ListRules { .. } | CliCommand::ListBlocked => Some(RULE_CSV_HEADERS),
        CliCommand::NetworkAlerts { .. } => Some(NETWORK_ALERT_CSV_HEADERS),
        CliCommand::IdsAlerts { .. } => Some(IDS_ALERT_CSV_HEADERS),
        CliCommand::AuditTail { .. } => Some(AUDIT_CSV_HEADERS),
        CliCommand::Connections { .. } => Some(CONNECTION_CSV_HEADERS),
        CliCommand::Dns { .. } => Some(DNS_CSV_HEADERS),
        _ => None,
    }
}

fn write_text_file(path: &Path, content: &str) -> Result<(), CliFailure> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|err| {
                CliFailure::new(2, "io_error", format!("{}: {err}", parent.display()))
            })?;
        }
    }
    std::fs::write(path, content)
        .map_err(|err| CliFailure::new(2, "io_error", format!("{}: {err}", path.display())))
}

fn fetch_rules_view() -> Result<RulesView, CliFailure> {
    query_typed::<RulesView>(cmd::RULES_LIST, Value::Null, 3000)
}

fn rules_human(lang: Lang, rules: &[RuleDto]) -> String {
    let headers = [
        pick(lang, "规则名", "Name"),
        pick(lang, "类型", "Kind"),
        pick(lang, "目标", "Value"),
        pick(lang, "动作", "Action"),
        pick(lang, "到期", "Expiry"),
        pick(lang, "分组", "Group"),
        pick(lang, "远端IP", "Remote IP"),
        pick(lang, "启用", "Enabled"),
    ];
    let headers_ref: Vec<&str> = headers.iter().map(String::as_str).collect();
    let rows: Vec<Vec<String>> = rules
        .iter()
        .map(|rule| {
            vec![
                rule.name.clone(),
                rule.kind.clone(),
                rule.value.clone(),
                rule.action.clone(),
                if rule.expiry.trim().is_empty() {
                    "permanent".to_string()
                } else {
                    rule.expiry.clone()
                },
                rule.group.clone(),
                rule.remote_ip.clone().unwrap_or_default(),
                rule.enabled.to_string(),
            ]
        })
        .collect();
    render_table(&headers_ref, &rows)
}

fn format_rules(lang: Lang, rules: &[RuleDto]) -> String {
    format!(
        "{}: {}\n{}",
        pick(lang, "规则数", "Rules"),
        rules.len(),
        rules_human(lang, rules)
    )
}

fn parse_path_list(target: &str, lang: Lang) -> Result<Vec<String>, CliFailure> {
    if let Some(path) = target.strip_prefix('@') {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            CliFailure::new(
                2,
                "io_error",
                format!(
                    "{} {}: {err}",
                    pick(lang, "读取列表失败", "Failed to read list"),
                    path
                ),
            )
        })?;
        let items: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_string)
            .collect();
        if items.is_empty() {
            return Err(CliFailure::new(
                1,
                "empty_list",
                pick(lang, "列表文件为空", "List file is empty"),
            ));
        }
        Ok(items)
    } else {
        Ok(vec![target.to_string()])
    }
}

fn normalize_rule_key(value: &str) -> String {
    let trimmed = value.trim();
    trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn expiry_token(minutes: Option<u32>, until_reboot: bool) -> String {
    if until_reboot {
        return "next-boot".to_string();
    }
    let Some(minutes) = minutes else {
        return String::new();
    };
    let at = chrono::Utc::now() + chrono::Duration::minutes(i64::from(minutes));
    format!("自动解除={}", at.format("%Y-%m-%dT%H:%M:%SZ"))
}

fn alert_unread(status: &str) -> bool {
    let status = status.trim();
    status.is_empty() || status.eq_ignore_ascii_case("new")
}

fn network_status_human(lang: Lang, view: &NetworkDetectionView) -> String {
    let status = &view.status;
    let mut out = format!(
        "{}\n",
        render_table(
            &["field", "value"],
            &[
                vec!["enabled".to_string(), status.enabled.to_string()],
                vec!["running".to_string(), status.running.to_string()],
                vec!["preparing".to_string(), status.preparing.to_string()],
                vec!["collecting".to_string(), status.collecting.to_string()],
                vec![
                    "suricataVersion".to_string(),
                    status.suricata_version.clone().unwrap_or_default(),
                ],
                vec![
                    "rulesVersion".to_string(),
                    status.rules_version.clone().unwrap_or_default(),
                ],
                vec!["ruleCount".to_string(), status.rule_count.to_string()],
                vec!["ruleProfile".to_string(), status.rule_profile.clone()],
                vec!["eventsSeen".to_string(), status.events_seen.to_string()],
                vec!["eventsLost".to_string(), status.events_lost.to_string()],
                vec!["alertsNew".to_string(), status.alerts_new.to_string()],
                vec!["alertsTotal".to_string(), status.alerts_total.to_string()],
                vec!["activeBlocks".to_string(), status.active_blocks.to_string()],
                vec![
                    "captureDevice".to_string(),
                    status.capture_device_name.clone().unwrap_or_default(),
                ],
                vec![
                    "captureFallback".to_string(),
                    status.capture_device_fallback.to_string(),
                ],
                vec![
                    "evePath".to_string(),
                    status.eve_path.clone().unwrap_or_default(),
                ],
                vec![
                    "lastError".to_string(),
                    status.last_error.clone().unwrap_or_default(),
                ],
            ],
        )
    );
    out.push_str(&format!(
        "settings: enabled={} profile={} notify={} retentionDays={} categories={} device={}\n",
        view.settings.enabled,
        view.settings.rule_profile,
        view.settings.notify,
        view.settings.retention_days,
        view.settings.enabled_rule_categories.join(","),
        view.settings.capture_device_id
    ));
    out.push_str(&format!(
        "{}: {}  {}: {}\n",
        pick(lang, "告警", "Alerts"),
        view.alerts.len(),
        pick(lang, "封禁", "Blocks"),
        view.blocks.len()
    ));
    out
}

fn network_alerts_human(lang: Lang, alerts: &[contracts::NetworkAlertDto]) -> String {
    let headers = [
        pick(lang, "时间", "Time"),
        pick(lang, "级别", "Severity"),
        pick(lang, "分类", "Category"),
        pick(lang, "置信度", "Confidence"),
        pick(lang, "规则", "Signature"),
        pick(lang, "协议", "Protocol"),
        pick(lang, "本机", "Local"),
        pick(lang, "远端", "Remote"),
        pick(lang, "进程", "Process"),
        pick(lang, "证据", "Evidence"),
        pick(lang, "状态", "Status"),
        pick(lang, "拦截", "Block"),
    ];
    let headers_ref: Vec<&str> = headers.iter().map(String::as_str).collect();
    let rows: Vec<Vec<String>> = alerts
        .iter()
        .map(|alert| {
            vec![
                format_time(alert.time_unix_ms),
                alert.severity.clone(),
                if alert.rule_category.trim().is_empty() {
                    alert.category.clone()
                } else {
                    alert.rule_category.clone()
                },
                alert.confidence.to_string(),
                alert.signature.clone(),
                alert.protocol.clone(),
                format_endpoint(&alert.local_address, alert.local_port),
                format_endpoint(&alert.remote_address, alert.remote_port),
                if alert.process_name.trim().is_empty() {
                    alert.pid.to_string()
                } else {
                    format!("{} ({})", alert.process_name, alert.pid)
                },
                alert.evidence.clone(),
                alert.status.clone(),
                alert.block_state.clone(),
            ]
        })
        .collect();
    render_table(&headers_ref, &rows)
}

fn ids_alerts_human(lang: Lang, alerts: &[contracts::IdsAlertDto]) -> String {
    let headers = [
        pick(lang, "时间", "Time"),
        pick(lang, "级别", "Severity"),
        pick(lang, "规则", "Rule"),
        pick(lang, "进程", "Process"),
        "PID".to_string(),
        pick(lang, "目标", "Target"),
        pick(lang, "证据", "Evidence"),
        pick(lang, "状态", "Status"),
        pick(lang, "远端", "Remote"),
    ];
    let headers_ref: Vec<&str> = headers.iter().map(String::as_str).collect();
    let rows: Vec<Vec<String>> = alerts
        .iter()
        .map(|alert| {
            let rule = if alert.rule_name.trim().is_empty() {
                alert.rule_id.clone()
            } else {
                alert.rule_name.clone()
            };
            let remote = match (&alert.remote_address, alert.remote_port) {
                (Some(address), port) if !address.trim().is_empty() => {
                    format_endpoint(address, port)
                }
                _ => String::new(),
            };
            vec![
                format_time(alert.time_unix_ms),
                alert.severity.clone(),
                rule,
                alert.process_name.clone(),
                alert.pid.to_string(),
                alert.target.clone(),
                alert.evidence.clone(),
                alert.status.clone(),
                remote,
            ]
        })
        .collect();
    render_table(&headers_ref, &rows)
}

fn format_time(unix_ms: i64) -> String {
    match chrono::Local.timestamp_millis_opt(unix_ms).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => "-".to_string(),
    }
}

fn format_endpoint(address: &str, port: u32) -> String {
    if address.trim().is_empty() {
        "-".to_string()
    } else if port == 0 {
        address.to_string()
    } else if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

use chrono::TimeZone;

fn fetch_audit(limit: usize) -> Result<AuditQueryResult, CliFailure> {
    let size = u32::try_from(limit).unwrap_or(u32::MAX).max(1);
    query_typed::<AuditQueryResult>(cmd::QUERY_AUDIT, json!({"page": 1, "size": size}), 3000)
}

fn fetch_dns(limit: usize) -> Result<DnsQueryResult, CliFailure> {
    let limit = u32::try_from(limit).unwrap_or(u32::MAX).max(1);
    query_typed::<DnsQueryResult>(cmd::QUERY_DNS, json!({"limit": limit, "offset": 0}), 3000)
}

fn fetch_network_view() -> Result<NetworkDetectionView, CliFailure> {
    query_typed::<NetworkDetectionView>(cmd::QUERY_NETWORK_DETECTION, Value::Null, 3000)
}

fn fetch_ids_view() -> Result<IdsView, CliFailure> {
    query_typed::<IdsView>(cmd::QUERY_IDS_ALERTS, Value::Null, 3000)
}

fn scan_connections_value(limit: Option<usize>) -> Result<(Value, String), CliFailure> {
    let mut cache = ProcessPathCache::new();
    let mut connections = corelib::scan_tcp_connections_with_cache(&mut cache)
        .map_err(|err| CliFailure::new(2, "scan_failed", err.to_string()))?;
    if let Some(limit) = limit {
        connections.truncate(limit);
    }
    let items: Vec<Value> = connections
        .iter()
        .map(|conn| {
            json!({
                "local": conn.local.to_string(),
                "remote": conn.remote.to_string(),
                "state": conn.state.as_str(),
                "pid": conn.pid,
                "processName": conn.process.process_name,
                "processPath": conn.process.path,
            })
        })
        .collect();
    let headers = ["Local", "Remote", "State", "PID", "Process", "Path"];
    let rows: Vec<Vec<String>> = connections
        .iter()
        .map(|conn| {
            vec![
                conn.local.to_string(),
                conn.remote.to_string(),
                conn.state.as_str().to_string(),
                conn.pid.to_string(),
                conn.process.process_name.clone(),
                conn.process.path.clone(),
            ]
        })
        .collect();
    let table = render_table(&headers, &rows);
    Ok((
        Value::Array(items),
        format!("Connections: {}\n{table}", connections.len()),
    ))
}

fn fetch_json_for_csv(kind: CsvKind) -> Result<Value, CliFailure> {
    match kind {
        CsvKind::Audit => json_value(&fetch_audit(5000)?.events),
        CsvKind::Dns => json_value(&fetch_dns(5000)?.records),
        CsvKind::Connections => scan_connections_value(None).map(|(value, _)| value),
        CsvKind::NetworkAlerts => json_value(&fetch_network_view()?.alerts),
        CsvKind::IdsAlerts => json_value(&fetch_ids_view()?.alerts),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Skipped,
}

impl CheckStatus {
    pub fn label(self, lang: Lang) -> &'static str {
        match (lang, self) {
            (_, CheckStatus::Ok) => "OK",
            (_, CheckStatus::Warn) => "WARN",
            (_, CheckStatus::Fail) => "FAIL",
            (Lang::Zh, CheckStatus::Skipped) => "未检查",
            (Lang::En, CheckStatus::Skipped) => "SKIP",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

fn doctor_check(name: &str, status: CheckStatus, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        status,
        detail: detail.into(),
    }
}

fn push_query_check<T>(
    checks: &mut Vec<DoctorCheck>,
    name: &str,
    result: Result<T, CliFailure>,
    service_online: bool,
    describe: impl FnOnce(&T) -> (CheckStatus, String),
) {
    match result {
        Ok(value) => {
            let (status, detail) = describe(&value);
            checks.push(doctor_check(name, status, detail));
        }
        Err(err) => checks.push(doctor_check(
            name,
            if service_online {
                CheckStatus::Fail
            } else {
                CheckStatus::Skipped
            },
            err.message,
        )),
    }
}

pub fn format_doctor_checks(lang: Lang, checks: &[DoctorCheck]) -> String {
    checks
        .iter()
        .map(|check| {
            format!(
                "[{}] {}: {}",
                check.status.label(lang),
                check.name,
                check.detail
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn build_doctor_checks(protected: &ProtectedBootInfo) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let status = fetch_status(1500);
    let service_online = status.is_ok();
    match &status {
        Ok(payload) => {
            checks.push(doctor_check(
                "service",
                CheckStatus::Ok,
                format!(
                    "{} {} uptime={}",
                    payload.service_name,
                    payload.service_version,
                    format_uptime_ms(payload.uptime_ms)
                ),
            ));
            if payload.protocol_version == PROTOCOL_VERSION {
                checks.push(doctor_check(
                    "protocolVersion",
                    CheckStatus::Ok,
                    payload.protocol_version.to_string(),
                ));
            } else {
                checks.push(doctor_check(
                    "protocolVersion",
                    CheckStatus::Fail,
                    format!(
                        "got {}, expected {}",
                        payload.protocol_version, PROTOCOL_VERSION
                    ),
                ));
            }
            let failed: Vec<String> = payload
                .modules
                .iter()
                .filter(|m| m.state == contracts::ModuleState::Failed)
                .map(|m| format!("{}: {}", m.name, m.detail))
                .collect();
            let not_running: Vec<String> = payload
                .modules
                .iter()
                .filter(|m| m.state != contracts::ModuleState::Running)
                .map(|m| format!("{}={}", m.name, m.state.as_str()))
                .collect();
            if !failed.is_empty() {
                checks.push(doctor_check(
                    "modules",
                    CheckStatus::Fail,
                    format!("failed: {}", failed.join("; ")),
                ));
            } else if !not_running.is_empty() {
                checks.push(doctor_check(
                    "modules",
                    CheckStatus::Warn,
                    not_running.join(", "),
                ));
            } else {
                checks.push(doctor_check(
                    "modules",
                    CheckStatus::Ok,
                    format!(
                        "{}/{} running",
                        payload.modules.len(),
                        payload.modules.len()
                    ),
                ));
            }
            if payload.protected_mode {
                checks.push(doctor_check(
                    "protectedMode",
                    CheckStatus::Ok,
                    format!(
                        "enabled owner={} fingerprint={} authRejections={}",
                        payload.owner_sid.as_deref().unwrap_or("-"),
                        payload.key_fingerprint.as_deref().unwrap_or("-"),
                        payload.auth_rejections
                    ),
                ));
            } else {
                let local = if protected.configured {
                    format!(
                        "local config present; signer={}",
                        if protected.signer_ready {
                            "ready"
                        } else {
                            "unavailable"
                        }
                    )
                } else {
                    "not configured".to_string()
                };
                checks.push(doctor_check(
                    "protectedMode",
                    CheckStatus::Warn,
                    format!("disabled ({local})"),
                ));
            }
        }
        Err(err) => {
            checks.push(doctor_check(
                "service",
                CheckStatus::Fail,
                err.message.clone(),
            ));
            let offline = format!(
                "service unavailable (local protected configured={})",
                protected.configured
            );
            for name in [
                "protocolVersion",
                "modules",
                "protectedMode",
                "npcap",
                "rules",
                "ids",
                "networkDetection",
                "incidents",
            ] {
                checks.push(doctor_check(name, CheckStatus::Skipped, offline.clone()));
            }
            return checks;
        }
    }

    push_query_check(
        &mut checks,
        "npcap",
        query_typed::<contracts::AntiScanView>(cmd::QUERY_ANTISCAN, Value::Null, 1500),
        service_online,
        |view| {
            if view.status.npcap_available {
                (
                    CheckStatus::Ok,
                    pick(Lang::Zh, "Npcap 可用", "Npcap available"),
                )
            } else {
                (
                    CheckStatus::Warn,
                    pick(Lang::Zh, "Npcap 不可用", "Npcap unavailable"),
                )
            }
        },
    );
    push_query_check(
        &mut checks,
        "rules",
        fetch_rules_view(),
        service_online,
        |view| {
            (
                CheckStatus::Ok,
                format!("{} rules (revision {})", view.rules.len(), view.revision),
            )
        },
    );
    push_query_check(
        &mut checks,
        "ids",
        fetch_ids_view(),
        service_online,
        |view| {
            (
                CheckStatus::Ok,
                format!(
                    "enabled={} collecting={} alertsNew={} alertsTotal={}",
                    view.status.enabled,
                    view.status.collecting,
                    view.status.alerts_new,
                    view.status.alerts_total
                ),
            )
        },
    );
    push_query_check(
        &mut checks,
        "networkDetection",
        fetch_network_view(),
        service_online,
        |view| {
            (
                CheckStatus::Ok,
                format!(
                    "enabled={} running={} collecting={} ruleCount={} blocks={}",
                    view.status.enabled,
                    view.status.running,
                    view.status.collecting,
                    view.status.rule_count,
                    view.status.active_blocks
                ),
            )
        },
    );
    push_query_check(
        &mut checks,
        "incidents",
        query_typed::<IncidentsView>(cmd::QUERY_INCIDENTS, Value::Null, 1500),
        service_online,
        |view| {
            (
                CheckStatus::Ok,
                format!(
                    "started={} active={} incidents={}",
                    view.status.started,
                    view.status.active_incidents,
                    view.incidents.len()
                ),
            )
        },
    );
    checks
}

fn doctor_report_value(checks: &[DoctorCheck]) -> Value {
    let has_fail = checks.iter().any(|check| check.status == CheckStatus::Fail);
    json!({"checks": checks, "ok": !has_fail})
}

fn run_diagnostic_bundle(
    paths: &AppPaths,
    protected: &ProtectedBootInfo,
    dir: Option<&str>,
    lang: Lang,
) -> Result<(Value, String), CliFailure> {
    let bundle_dir = match dir {
        Some(dir) => std::path::PathBuf::from(dir),
        None => paths
            .local_data_dir()
            .join("diagnostics")
            .join(format!("bundle-{}", corelib::clock::compact_timestamp())),
    };
    std::fs::create_dir_all(&bundle_dir).map_err(|err| {
        CliFailure::new(2, "io_error", format!("{}: {err}", bundle_dir.display()))
    })?;
    let now = corelib::clock::now_unix_ms();

    let status_value = match fetch_status(1500) {
        Ok(status) => serde_json::to_value(&status).unwrap_or(Value::Null),
        Err(err) => json!({"ok": false, "error": {"code": err.code, "message": err.message}}),
    };
    write_text_file(
        &bundle_dir.join("status.json"),
        &serde_json::to_string_pretty(&status_value).unwrap_or_default(),
    )?;

    let checks = build_doctor_checks(protected);
    let doctor_json = json!({"generatedAt": now, "checks": checks, "ok": !checks.iter().any(|c| c.status == CheckStatus::Fail)});
    write_text_file(
        &bundle_dir.join("doctor.json"),
        &serde_json::to_string_pretty(&doctor_json).unwrap_or_default(),
    )?;

    let environment = json!({
        "generatedAt": now,
        "uiVersion": env!("CARGO_PKG_VERSION"),
        "protocolVersion": PROTOCOL_VERSION,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "lang": lang.code(),
        "paths": {
            "serviceDataDir": paths.service_data_dir().display().to_string(),
            "localDataDir": paths.local_data_dir().display().to_string(),
            "serviceLogsDir": paths.service_logs_dir().display().to_string(),
            "uiSettingsFile": paths.ui_settings_file().display().to_string(),
        },
        "protectedMode": {
            "configured": protected.configured,
            "ownerSid": protected.owner_sid,
            "keyFingerprint": protected.key_fingerprint,
            "signerReady": protected.signer_ready,
        },
        "note": "protected-mode private key and config are intentionally excluded from the bundle",
    });
    write_text_file(
        &bundle_dir.join("environment.json"),
        &serde_json::to_string_pretty(&environment).unwrap_or_default(),
    )?;

    let mut logs_copied: Vec<String> = Vec::new();
    let mut logs_skipped: Vec<String> = Vec::new();
    let logs_dir = paths.service_logs_dir();
    match std::fs::read_dir(&logs_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                    continue;
                };
                if !(name.starts_with("service-") && name.ends_with(".log")) || !path.is_file() {
                    continue;
                }
                let dest_dir = bundle_dir.join("logs");
                if let Err(err) = std::fs::create_dir_all(&dest_dir) {
                    logs_skipped.push(format!("{name}: {err}"));
                    continue;
                }
                match std::fs::copy(&path, dest_dir.join(name)) {
                    Ok(_) => logs_copied.push(format!("logs/{name}")),
                    Err(err) => logs_skipped.push(format!("{name}: {err}")),
                }
            }
            if logs_copied.is_empty() && logs_skipped.is_empty() {
                logs_skipped.push("no service-*.log found".to_string());
            }
        }
        Err(err) => logs_skipped.push(format!("{}: {err}", logs_dir.display())),
    }

    let path_text = bundle_dir.display().to_string();
    let mut human = format!(
        "{}: {path_text}\n",
        pick(lang, "诊断包已生成", "Diagnostic bundle created")
    );
    human.push_str(&format!(
        "{}: {}\n",
        pick(lang, "已复制日志", "Logs copied"),
        if logs_copied.is_empty() {
            "-".to_string()
        } else {
            logs_copied.join(", ")
        }
    ));
    if !logs_skipped.is_empty() {
        human.push_str(&format!(
            "{}: {}\n",
            pick(lang, "跳过日志", "Logs skipped"),
            logs_skipped.join(", ")
        ));
    }
    let data = json!({
        "path": path_text,
        "files": ["status.json", "doctor.json", "environment.json"],
        "logsCopied": logs_copied,
        "logsSkipped": logs_skipped,
    });
    Ok((data, human))
}

fn execute(
    command: &CliCommand,
    opts: &CliOptions,
    lang: Lang,
    paths: &AppPaths,
    protected: &ProtectedBootInfo,
) -> Result<(Value, String), CliFailure> {
    match command {
        CliCommand::Status => {
            let status = fetch_status(2000)?;
            let human = format_status_human(lang, &status, Some(protected));
            Ok((json_value(&status)?, human))
        }
        CliCommand::ServiceStatus => {
            let status = fetch_status(2000)?;
            let human = format_status_human(lang, &status, None);
            Ok((json_value(&status)?, human))
        }
        CliCommand::ListRules { action } => {
            let view = fetch_rules_view()?;
            let rules: Vec<RuleDto> = view
                .rules
                .into_iter()
                .filter(|rule| action.as_deref().is_none_or(|a| rule.action == a))
                .collect();
            let human = format_rules(lang, &rules);
            Ok((json_value(&rules)?, human))
        }
        CliCommand::ListBlocked => {
            let view = fetch_rules_view()?;
            let rules: Vec<RuleDto> = view
                .rules
                .into_iter()
                .filter(|rule| rule.action == "block")
                .collect();
            let human = format_rules(lang, &rules);
            Ok((json_value(&rules)?, human))
        }
        CliCommand::Block {
            target,
            minutes,
            until_reboot,
        } => {
            let targets = parse_path_list(target, lang)?;
            let expiry = expiry_token(*minutes, *until_reboot);
            let steps: Vec<WriteStep> = targets
                .iter()
                .map(|path| WriteStep {
                    command: cmd::RULES_ADD_PROGRAM,
                    params: json!({
                        "value": path,
                        "action": "block",
                        "expiry": expiry,
                    }),
                    label: format!("{} {path}", pick(lang, "添加阻止规则", "Block program")),
                })
                .collect();
            run_write_steps(opts, lang, steps)
        }
        CliCommand::Unblock {
            target,
            name,
            require_match,
        } => {
            let targets = parse_path_list(target, lang)?;
            let view = fetch_rules_view()?;
            let mut matched_names: Vec<String> = Vec::new();
            let mut unmatched: Vec<String> = Vec::new();
            for item in &targets {
                let matches: Vec<&RuleDto> = view
                    .rules
                    .iter()
                    .filter(|rule| {
                        if *name {
                            rule.name.eq_ignore_ascii_case(item)
                        } else {
                            rule.action == "block"
                                && normalize_rule_key(&rule.value) == normalize_rule_key(item)
                        }
                    })
                    .collect();
                if matches.is_empty() {
                    unmatched.push(item.clone());
                }
                for rule in matches {
                    if !matched_names.contains(&rule.name) {
                        matched_names.push(rule.name.clone());
                    }
                }
            }
            if *require_match && !unmatched.is_empty() {
                return Err(CliFailure::new(
                    4,
                    "not_found",
                    format!(
                        "{}: {}",
                        pick(lang, "未找到匹配规则", "No matching rules"),
                        unmatched.join(", ")
                    ),
                ));
            }
            if matched_names.is_empty() {
                return Ok((
                    json!({"deleted": 0, "matched": 0}),
                    pick(lang, "未找到匹配规则", "No matching rules"),
                ));
            }
            let steps: Vec<WriteStep> = matched_names
                .iter()
                .map(|rule_name| WriteStep {
                    command: cmd::RULES_DELETE,
                    params: json!({"ruleName": rule_name}),
                    label: format!("{} {rule_name}", pick(lang, "删除规则", "Delete rule")),
                })
                .collect();
            run_write_steps(opts, lang, steps)
        }
        CliCommand::UnblockAll => {
            let steps = vec![WriteStep {
                command: cmd::RULES_CLEAR_BLOCKLIST,
                params: Value::Null,
                label: pick(lang, "清空黑名单", "Clear blocklist"),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::ExportRules { file, action } => {
            let params = match action {
                Some(action) => json!({"action": action}),
                None => Value::Null,
            };
            let exported =
                query_typed::<contracts::RuleExportResult>(cmd::RULES_EXPORT, params, 3000)?;
            let exists = std::path::Path::new(file).exists();
            if opts.dry_run {
                let data = json!({
                    "dryRun": true,
                    "command": cmd::RULES_EXPORT,
                    "file": file,
                    "action": action,
                    "wouldOverwrite": exists,
                    "bytes": exported.json.len(),
                });
                let human = format!(
                    "{}: {file} ({} {})",
                    pick(lang, "预览导出规则", "Export preview"),
                    exported.json.len(),
                    pick(lang, "字节", "bytes")
                );
                return Ok((data, human));
            }
            if exists && !opts.yes {
                return Err(CliFailure::new(
                    1,
                    "confirmation_required",
                    format!(
                        "{}: {file} (--yes)",
                        pick(
                            lang,
                            "导出文件已存在，需要 --yes 覆盖",
                            "Export file exists; --yes required to overwrite"
                        )
                    ),
                ));
            }
            write_text_file(std::path::Path::new(file), &exported.json)?;
            let human = format!("{} {file}", pick(lang, "已导出规则到", "Exported rules to"));
            Ok((json!({"file": file, "bytes": exported.json.len()}), human))
        }
        CliCommand::ImportRules { file, action } => {
            let raw = std::fs::read_to_string(file)
                .map_err(|err| CliFailure::new(2, "io_error", format!("{}: {err}", file)))?;
            if opts.dry_run {
                let data = json!({
                    "dryRun": true,
                    "command": cmd::RULES_IMPORT,
                    "action": action,
                    "file": file,
                    "bytes": raw.len(),
                });
                return Ok((
                    data,
                    format!(
                        "{}: {} {file} ({} {})",
                        pick(lang, "预览导入规则", "Import preview"),
                        action,
                        raw.len(),
                        pick(lang, "字节", "bytes")
                    ),
                ));
            }
            let steps = vec![WriteStep {
                command: cmd::RULES_IMPORT,
                params: json!({"action": action, "json": raw}),
                label: format!("{} {file}", pick(lang, "导入规则", "Import rules")),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkStatus => {
            let view = fetch_network_view()?;
            let human = network_status_human(lang, &view);
            Ok((json_value(&view)?, human))
        }
        CliCommand::NetworkAlerts { limit, unread } => {
            let view = fetch_network_view()?;
            let mut alerts: Vec<contracts::NetworkAlertDto> = view
                .alerts
                .into_iter()
                .filter(|alert| !*unread || alert_unread(&alert.status))
                .collect();
            if let Some(limit) = limit {
                alerts.truncate(*limit);
            }
            let human = format!(
                "{}: {}\n{}",
                pick(lang, "网络告警数", "Network alerts"),
                alerts.len(),
                network_alerts_human(lang, &alerts)
            );
            Ok((json_value(&alerts)?, human))
        }
        CliCommand::NetworkAck { alert_id } => {
            let view = fetch_network_view()?;
            if !view.alerts.iter().any(|alert| alert.id == *alert_id) {
                return Err(CliFailure::new(
                    4,
                    "not_found",
                    format!(
                        "{}: {alert_id}",
                        pick(lang, "未找到告警", "Alert not found")
                    ),
                ));
            }
            let steps = vec![WriteStep {
                command: cmd::ALERT_NETWORK_ACK,
                params: json!({"networkAlertId": alert_id}),
                label: format!("{} {alert_id}", pick(lang, "标记已读", "Ack alert")),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkClear => {
            let steps = vec![WriteStep {
                command: cmd::ALERT_NETWORK_CLEAR,
                params: Value::Null,
                label: pick(lang, "清空网络告警", "Clear network alerts"),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkBlock {
            alert_id,
            scope,
            minutes,
        } => {
            let view = fetch_network_view()?;
            if !view.alerts.iter().any(|alert| alert.id == *alert_id) {
                return Err(CliFailure::new(
                    4,
                    "not_found",
                    format!(
                        "{}: {alert_id}",
                        pick(lang, "未找到告警", "Alert not found")
                    ),
                ));
            }
            let request = NetworkRequest {
                network_alert_id: Some(alert_id.clone()),
                network_block_kind: Some(scope.clone()),
                network_block_target: None,
                network_block_minutes: *minutes,
                ..Default::default()
            };
            let steps = vec![WriteStep {
                command: cmd::BLOCK_NETWORK_ALERT,
                params: json_value(&request)?,
                label: format!(
                    "{} {alert_id} ({scope}, {minutes}m)",
                    pick(lang, "封禁网络告警", "Block network alert")
                ),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkUnblock { block_id } => {
            let view = fetch_network_view()?;
            if !view.blocks.iter().any(|block| block.id == *block_id) {
                return Err(CliFailure::new(
                    4,
                    "not_found",
                    format!(
                        "{}: {block_id}",
                        pick(lang, "未找到封禁", "Block not found")
                    ),
                ));
            }
            let steps = vec![WriteStep {
                command: cmd::RELEASE_NETWORK_BLOCK,
                params: json!({"networkBlockId": block_id}),
                label: format!("{} {block_id}", pick(lang, "解除网络封禁", "Release block")),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkUnblockAll => {
            let steps = vec![WriteStep {
                command: cmd::RELEASE_ALL_NETWORK_BLOCKS,
                params: json!({"networkBlockReleaseAll": true}),
                label: pick(lang, "解除全部网络封禁", "Release all network blocks"),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkSetAdapter { adapter } => {
            let view = fetch_network_view()?;
            let mut settings = view.settings;
            settings.capture_device_id = if adapter == "auto" {
                String::new()
            } else {
                adapter.clone()
            };
            let request = NetworkRequest {
                network_detection_settings: Some(settings),
                ..Default::default()
            };
            let steps = vec![WriteStep {
                command: cmd::CONFIGURE_NETWORK_DETECTION,
                params: json_value(&request)?,
                label: format!("{} {adapter}", pick(lang, "设置监听网卡", "Set adapter")),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::NetworkSetCategories { categories } => {
            let view = fetch_network_view()?;
            let mut settings = view.settings;
            settings.enabled_rule_categories = categories.clone();
            let request = NetworkRequest {
                network_detection_settings: Some(settings),
                ..Default::default()
            };
            let steps = vec![WriteStep {
                command: cmd::CONFIGURE_NETWORK_DETECTION,
                params: json_value(&request)?,
                label: format!(
                    "{} {}",
                    pick(lang, "设置规则分类", "Set rule categories"),
                    categories.join(",")
                ),
            }];
            run_write_steps(opts, lang, steps)
        }
        CliCommand::AuditTail { limit } => {
            let limit = limit.unwrap_or(50);
            let result = fetch_audit(limit)?;
            let mut events = result.events;
            events.truncate(limit);
            let headers = [
                pick(lang, "时间", "Time"),
                pick(lang, "类型", "Kind"),
                pick(lang, "进程", "Process"),
                pick(lang, "远端", "Remote"),
                pick(lang, "域名", "Domain"),
            ];
            let headers_ref: Vec<&str> = headers.iter().map(String::as_str).collect();
            let rows: Vec<Vec<String>> = events
                .iter()
                .map(|event| {
                    vec![
                        format_time(event.time_unix_ms),
                        event.kind.clone(),
                        event.process_path.clone(),
                        format_endpoint(&event.remote_address, u32::from(event.remote_port)),
                        event.domain.clone().unwrap_or_default(),
                    ]
                })
                .collect();
            let human = format!(
                "{}: {}\n{}",
                pick(lang, "审计记录数", "Audit events"),
                events.len(),
                render_table(&headers_ref, &rows)
            );
            Ok((json_value(&events)?, human))
        }
        CliCommand::Connections { limit } => scan_connections_value(*limit),
        CliCommand::Dns { limit } => {
            let limit = limit.unwrap_or(50);
            let result = fetch_dns(limit)?;
            let mut records = result.records;
            records.truncate(limit);
            let headers = [
                pick(lang, "时间", "Time"),
                "PID".to_string(),
                pick(lang, "进程", "Process"),
                pick(lang, "查询域名", "Query name"),
                pick(lang, "状态", "Status"),
            ];
            let headers_ref: Vec<&str> = headers.iter().map(String::as_str).collect();
            let rows: Vec<Vec<String>> = records
                .iter()
                .map(|record| {
                    vec![
                        format_time(record.time_unix_ms),
                        record.pid.to_string(),
                        if record.process_name.trim().is_empty() {
                            record.process_path.clone()
                        } else {
                            record.process_name.clone()
                        },
                        record.query_name.clone(),
                        record.status.clone(),
                    ]
                })
                .collect();
            let human = format!(
                "{}: {}\n{}",
                pick(lang, "DNS 记录数", "DNS records"),
                records.len(),
                render_table(&headers_ref, &rows)
            );
            Ok((json_value(&records)?, human))
        }
        CliCommand::IdsAlerts { limit } => {
            let view = fetch_ids_view()?;
            let mut alerts = view.alerts;
            if let Some(limit) = limit {
                alerts.truncate(*limit);
            }
            let human = format!(
                "{}: {}\n{}",
                pick(lang, "IDS 告警数", "IDS alerts"),
                alerts.len(),
                ids_alerts_human(lang, &alerts)
            );
            Ok((json_value(&alerts)?, human))
        }
        CliCommand::Doctor => {
            let checks = build_doctor_checks(protected);
            let data = doctor_report_value(&checks);
            let human = format_doctor_checks(lang, &checks);
            Ok((data, human))
        }
        CliCommand::DiagnosticBundle { dir } => {
            run_diagnostic_bundle(paths, protected, dir.as_deref(), lang)
        }
        CliCommand::ExportCsv { kind, file } => {
            let data = fetch_json_for_csv(*kind)?;
            let csv = csv_from_json_objects(&data, headers_for_csv_kind(*kind))
                .map_err(|err| CliFailure::new(2, "csv_error", err))?;
            if opts.dry_run {
                return Ok((
                    json!({"dryRun": true, "file": file, "rows": data.as_array().map(Vec::len).unwrap_or(0)}),
                    format!(
                        "{}: {file} ({} {})",
                        pick(lang, "预览导出 CSV", "CSV export preview"),
                        data.as_array().map(Vec::len).unwrap_or(0),
                        pick(lang, "行", "rows")
                    ),
                ));
            }
            write_text_file(std::path::Path::new(file), &csv)?;
            let rows = data.as_array().map(Vec::len).unwrap_or(0);
            Ok((
                json!({"file": file, "rows": rows}),
                format!(
                    "{} {file} ({rows} {})",
                    pick(lang, "已导出 CSV 到", "Exported CSV to"),
                    pick(lang, "行", "rows")
                ),
            ))
        }
        CliCommand::LogPath => {
            let dir = paths.service_logs_dir().display().to_string();
            Ok((json!({"logDir": dir}), dir))
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<(CliOptions, CliCommand), ParseError> {
        parse_args(
            &args
                .iter()
                .map(|arg| (*arg).to_string())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn help_text_lists_core_commands() {
        let text = usage_text_lang(Lang::Zh);
        assert!(usage_text_lang(Lang::En).contains("--doctor"));
        for needle in [
            "--check",
            "--version",
            "--status",
            "--service-status",
            "--list-rules",
            "--list-blocked",
            "--block",
            "--unblock",
            "--unblock-all",
            "--export-rules",
            "--import-rules",
            "--network-status",
            "--network-alerts",
            "--network-ack",
            "--network-clear",
            "--network-block",
            "--network-unblock",
            "--network-unblock-all",
            "--network-set-adapter",
            "--network-set-categories",
            "--audit-tail",
            "--connections",
            "--dns",
            "--ids-alerts",
            "--doctor",
            "--diagnostic-bundle",
            "--export-csv",
            "--log-path",
            "--json",
            "--format",
            "--lang",
            "--quiet",
            "--dry-run",
            "--yes",
        ] {
            assert!(text.contains(needle), "help missing {needle}");
        }
    }

    #[test]
    fn parse_read_commands_and_global_options() {
        let (opts, command) = parse(&["--json", "--lang", "en", "--quiet", "--status"]).unwrap();
        assert_eq!(opts.format, OutputFormat::Json);
        assert_eq!(opts.lang, LangChoice::En);
        assert!(opts.quiet);
        assert_eq!(command, CliCommand::Status);

        let (opts, command) =
            parse(&["--format", "csv", "--list-rules", "--action", "block"]).unwrap();
        assert_eq!(opts.format, OutputFormat::Csv);
        assert_eq!(
            command,
            CliCommand::ListRules {
                action: Some("block".to_string())
            }
        );

        let (_, command) = parse(&["--list-blocked"]).unwrap();
        assert_eq!(command, CliCommand::ListBlocked);

        let (_, command) = parse(&["--service-status"]).unwrap();
        assert_eq!(command, CliCommand::ServiceStatus);

        let (_, command) = parse(&["--log-path"]).unwrap();
        assert_eq!(command, CliCommand::LogPath);
    }

    #[test]
    fn parse_write_commands_and_confirmation() {
        let (_, command) = parse(&["--block", r"C:\Apps\a.exe", "--minutes", "30"]).unwrap();
        assert_eq!(
            command,
            CliCommand::Block {
                target: r"C:\Apps\a.exe".to_string(),
                minutes: Some(30),
                until_reboot: false,
            }
        );

        let (_, command) = parse(&["--block", r"C:\Apps\a.exe", "--until-reboot"]).unwrap();
        assert!(matches!(
            command,
            CliCommand::Block {
                until_reboot: true,
                minutes: None,
                ..
            }
        ));

        assert_eq!(
            parse(&["--block", "@list.txt"]).unwrap_err(),
            ParseError::ConfirmationRequired("block".to_string())
        );
        let (opts, _) = parse(&["--block", "@list.txt", "--yes"]).unwrap();
        assert!(opts.yes);
        let (opts, _) = parse(&["--block", "@list.txt", "--dry-run"]).unwrap();
        assert!(opts.dry_run);

        assert_eq!(
            parse(&["--unblock-all"]).unwrap_err(),
            ParseError::ConfirmationRequired("unblock-all".to_string())
        );
        assert!(parse(&["--unblock-all", "--yes"]).is_ok());
        assert_eq!(
            parse(&["--network-block", "a1"]).unwrap_err(),
            ParseError::ConfirmationRequired("network-block".to_string())
        );
        let (_, command) = parse(&[
            "--network-block",
            "a1",
            "--scope",
            "ip",
            "--minutes",
            "5",
            "--yes",
        ])
        .unwrap();
        assert_eq!(
            command,
            CliCommand::NetworkBlock {
                alert_id: "a1".to_string(),
                scope: "ip".to_string(),
                minutes: 5,
            }
        );
        assert_eq!(
            parse(&["--network-block", "a1"]).unwrap_err().exit_code(),
            1
        );

        assert_eq!(
            parse(&["--network-clear"]).unwrap_err(),
            ParseError::ConfirmationRequired("network-clear".to_string())
        );
        assert_eq!(
            parse(&["--network-unblock-all"]).unwrap_err(),
            ParseError::ConfirmationRequired("network-unblock-all".to_string())
        );
        assert_eq!(
            parse(&["--import-rules", "f.json"]).unwrap_err(),
            ParseError::MissingRequired("--import-rules <文件> --action block|allow".to_string())
        );
        assert_eq!(
            parse(&["--import-rules", "f.json", "--action", "block"]).unwrap_err(),
            ParseError::ConfirmationRequired("import-rules".to_string())
        );
        assert!(parse(&["--import-rules", "f.json", "--action", "block", "--yes"]).is_ok());
    }

    #[test]
    fn parse_network_and_export_options() {
        let (_, command) = parse(&["--network-set-adapter", "auto"]).unwrap();
        assert_eq!(
            command,
            CliCommand::NetworkSetAdapter {
                adapter: "auto".to_string()
            }
        );
        let (_, command) = parse(&["--network-set-categories", "malware,dns,malware"]).unwrap();
        assert_eq!(
            command,
            CliCommand::NetworkSetCategories {
                categories: vec!["malware".to_string(), "dns".to_string()]
            }
        );
        assert!(matches!(
            parse(&["--network-set-categories", "bad"]),
            Err(ParseError::InvalidValue { .. })
        ));
        let (_, command) = parse(&["--export-csv", "ids-alerts", r"C:\Temp\ids.csv"]).unwrap();
        assert_eq!(
            command,
            CliCommand::ExportCsv {
                kind: CsvKind::IdsAlerts,
                file: r"C:\Temp\ids.csv".to_string(),
            }
        );
        assert!(matches!(
            parse(&["--export-csv", "bogus", "x"]),
            Err(ParseError::InvalidValue { .. })
        ));
        let (_, command) = parse(&["--diagnostic-bundle"]).unwrap();
        assert_eq!(command, CliCommand::DiagnosticBundle { dir: None });
        let (_, command) = parse(&["--diagnostic-bundle", r"C:\Temp\bundle"]).unwrap();
        assert_eq!(
            command,
            CliCommand::DiagnosticBundle {
                dir: Some(r"C:\Temp\bundle".to_string())
            }
        );
        let (_, command) = parse(&["--export-rules", "out.json", "--action", "allow"]).unwrap();
        assert_eq!(
            command,
            CliCommand::ExportRules {
                file: "out.json".to_string(),
                action: Some("allow".to_string()),
            }
        );
    }

    #[test]
    fn parse_errors_have_expected_exit_codes_and_messages() {
        assert_eq!(
            parse(&["--unknown-option"]),
            Err(ParseError::UnknownOption("--unknown-option".to_string()))
        );
        let unknown = parse(&["--unknown-option"]).unwrap_err();
        assert_eq!(unknown.exit_code(), 2);
        assert!(unknown.message(Lang::Zh).contains("未知参数"));
        assert!(unknown.message(Lang::En).contains("Unknown option"));

        let missing = parse(&["--block"]).unwrap_err();
        assert_eq!(missing, ParseError::MissingValue("--block".to_string()));
        assert_eq!(missing.exit_code(), 1);

        let missing_cmd = parse(&["--json"]).unwrap_err();
        assert_eq!(missing_cmd, ParseError::MissingCommand);

        let conflict =
            parse(&["--block", "a.exe", "--minutes", "5", "--until-reboot"]).unwrap_err();
        assert!(matches!(conflict, ParseError::Conflict(_)));

        let conflict_cmd = parse(&["--status", "--doctor"]).unwrap_err();
        assert!(matches!(conflict_cmd, ParseError::Conflict(_)));

        let json_conflict = parse(&["--json", "--format", "csv", "--status"]).unwrap_err();
        assert!(matches!(json_conflict, ParseError::Conflict(_)));

        let bad_scope = parse(&["--network-block", "a1", "--scope", "bad", "--yes"]).unwrap_err();
        assert!(matches!(bad_scope, ParseError::InvalidValue { .. }));

        let bad_action = parse(&["--list-rules", "--action", "nope"]).unwrap_err();
        assert!(matches!(bad_action, ParseError::InvalidValue { .. }));
    }

    #[test]
    fn csv_escaping_is_rfc4180_compatible() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("a\"b"), "\"a\"\"b\"");
        assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(
            csv_row(&["x".to_string(), "a,b".to_string(), "q\"uote".to_string(),]),
            "x,\"a,b\",\"q\"\"uote\""
        );
        let data = json!([
            {"id": "a", "name": "hello, world", "path": "C:\\A\"B"},
            {"id": "b", "name": null}
        ]);
        let csv = csv_from_json_objects(&data, &["id", "name", "path"]).unwrap();
        assert_eq!(
            csv,
            "id,name,path\r\na,\"hello, world\",\"C:\\A\"\"B\"\r\nb,,\r\n"
        );
        assert!(csv_from_json_objects(&json!({"a":1}), &["a"]).is_err());
    }

    #[test]
    fn doctor_formatting_and_report_shape() {
        let checks = vec![
            doctor_check("service", CheckStatus::Ok, "online"),
            doctor_check("npcap", CheckStatus::Warn, "unavailable"),
            doctor_check("rules", CheckStatus::Fail, "denied"),
            doctor_check("ids", CheckStatus::Skipped, "offline"),
        ];
        let zh = format_doctor_checks(Lang::Zh, &checks);
        assert!(zh.contains("[OK] service: online"));
        assert!(zh.contains("[WARN] npcap: unavailable"));
        assert!(zh.contains("[FAIL] rules: denied"));
        assert!(zh.contains("[未检查] ids: offline"));
        let en = format_doctor_checks(Lang::En, &checks);
        assert!(en.contains("[SKIP] ids: offline"));

        let report = doctor_report_value(&checks);
        assert_eq!(report["ok"], false);
        assert_eq!(report["checks"].as_array().unwrap().len(), 4);
        let json = serde_json::to_value(&checks[0]).unwrap();
        assert_eq!(json["name"], "service");
        assert_eq!(json["status"], "ok");

        let ok_checks = vec![doctor_check("service", CheckStatus::Ok, "online")];
        assert_eq!(doctor_report_value(&ok_checks)["ok"], true);
    }

    #[test]
    fn json_envelope_shape_matches_contract() {
        let success = json!({"schemaVersion": 1, "ok": true, "data": {"x": 1}});
        assert_eq!(success["schemaVersion"], 1);
        assert_eq!(success["ok"], true);
        assert_eq!(success["data"]["x"], 1);

        let failure = json!({
            "schemaVersion": 1,
            "ok": false,
            "error": {"code": "not_found", "message": "missing"},
        });
        assert_eq!(failure["ok"], false);
        assert_eq!(failure["error"]["code"], "not_found");
    }

    #[test]
    fn service_and_permission_error_mapping() {
        assert_eq!(
            failure_from_service(Some("not_found"), "x".to_string()).exit,
            4
        );
        assert_eq!(
            failure_from_service(Some("forbidden"), "x".to_string()).exit,
            3
        );
        assert_eq!(
            failure_from_service(Some("not_elevated"), "x".to_string()).exit,
            3
        );
        assert_eq!(
            failure_from_service(Some("internal"), "boom".to_string()).exit,
            2
        );
        assert_eq!(
            failure_from_message("提权被取消或提权助手执行失败".to_string()).exit,
            3
        );
        assert_eq!(
            failure_from_message("找不到提权助手 svc.exe".to_string()).exit,
            3
        );
        assert_eq!(
            failure_from_service(Some("invalid_request"), "规则不存在".to_string()).exit,
            4
        );
    }

    #[test]
    fn expiry_token_formats_permanent_reboot_and_minutes() {
        assert_eq!(expiry_token(None, false), "");
        assert_eq!(expiry_token(Some(10), true), "next-boot");
        let timed = expiry_token(Some(10), false);
        assert!(timed.starts_with("自动解除="));
        assert!(timed.ends_with('Z'));
    }

    #[test]
    fn status_human_outputs_protected_and_module_info() {
        let status = StatusPayload {
            service_name: "WinAppGuardSvc".to_string(),
            service_version: "0.1.0".to_string(),
            protocol_version: PROTOCOL_VERSION,
            started_unix_ms: 0,
            uptime_ms: 3_661_000,
            pid: 42,
            modules: vec![contracts::ModuleStatus {
                name: "ids".to_string(),
                state: contracts::ModuleState::Running,
                detail: "ok".to_string(),
                restarts: 0,
            }],
            block_rule_count: 2,
            allow_rule_count: 1,
            ip_rule_count: 0,
            strict_mode_active: false,
            strict_mode_permitted_count: 0,
            strict_mode_lockdown_active: false,
            strict_mode_lockdown_remaining_seconds: 0,
            protected_mode: true,
            owner_sid: Some("S-1-5-21".to_string()),
            key_fingerprint: Some("abc123".to_string()),
            auth_rejections: 1,
            ids_enabled: true,
            ids_collecting: true,
            ids_alerts_new: 3,
            network_detection_enabled: false,
            network_detection_collecting: false,
            network_alerts_new: 0,
            incidents_active: 2,
            process_monitor_running: true,
            process_table_entries: 10,
            process_events_seen: 5,
            process_events_lost: 0,
            process_lolbin_matches: 1,
            dns_bypass_count: 0,
            dns_bypass_last_remote: None,
            dns_bypass_last_unix_ms: None,
            dns_ttl_domains: 0,
            dns_ttl_short_domains: 0,
            dns_ttl_suspicious_domains: 0,
            dns_monitor_enabled: false,
            dns_monitor_collecting: false,
        };
        let info = ProtectedBootInfo {
            configured: true,
            owner_sid: Some("S-1-5-21".to_string()),
            key_fingerprint: Some("abc123".to_string()),
            created_unix_ms: Some(1),
            signer_ready: true,
            error: None,
        };
        let text = format_status_human(Lang::En, &status, Some(&info));
        assert!(text.contains("Protected mode: on"));
        assert!(text.contains("OwnerSid: S-1-5-21"));
        assert!(text.contains("incidents_active=2") || text.contains("Incidents: active=2"));
        assert!(text.contains("Local protected mode: configured=true signer=ready"));
        assert!(text.contains("01:01:01"));
    }
}

// __TESTS__
