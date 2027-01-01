use super::*;
use contracts::IdsStatusDto;

pub(crate) fn module_chinese_name(name: &str) -> &'static str {
    match name {
        "storage" => "存储与数据目录",
        "wfp" => "WFP 过滤引擎",
        "process" => "进程监控",
        "rules" => "规则管理",
        "audit" => "审计记录",
        "dns" => "DNS 记录",
        "dns-monitor" => "独立 DNS 监控",
        "config-integrity" => "配置完整性",
        "traffic" => "流量统计",
        "new-program-guard" => "新程序隔离",
        "antiscan" => "反扫描",
        "lan" => "局域网安全",
        "network-block" => "网络封禁",
        "first-request-guard" => "白名单防火墙",
        "ids" => "IDS 入侵检测",
        "network" => "网络检测",
        "incidents" => "事件链",
        "control-plane" => "控制面",
        _ => "未知模块",
    }
}

pub(crate) fn module_detail_text(detail: &str) -> String {
    let mut text = detail.to_string();
    for flag in [
        "（enabled=true）",
        "（enabled=false）",
        "（paused=true）",
        "（paused=false）",
        " persistent=true",
        " persistent=false",
    ] {
        text = text.replace(flag, "");
    }
    text
}

/// 健康度功能总控里独立 DNS 监控行的详情：模块详情 + 绕过次数与 TTL 指标。
#[allow(clippy::too_many_arguments)]
pub(crate) fn dns_monitor_detail_text(
    detail: &str,
    enabled: bool,
    collecting: bool,
    bypass_count: u64,
    ttl_domains: usize,
    ttl_short: usize,
    ttl_suspicious: usize,
    lang: Lang,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    let base = module_detail_text(detail);
    if !base.trim().is_empty() {
        parts.push(base.trim().to_string());
    }
    let state = if !enabled {
        lang.pick("未启用", "Disabled")
    } else if collecting {
        lang.pick("采集中", "Collecting")
    } else {
        lang.pick("已启用", "Enabled")
    };
    parts.push(state.to_string());
    parts.push(format!("{} {bypass_count}", lang.pick("绕过", "Bypass")));
    parts.push(format!(
        "{} {ttl_domains}",
        lang.pick("TTL 域名", "TTL domains")
    ));
    parts.push(format!(
        "{} {ttl_short}/{ttl_suspicious}",
        lang.pick("短/可疑 TTL", "Short/suspicious TTL")
    ));
    parts.join(" · ")
}

pub(crate) fn module_display_name<'a>(name: &'a str, lang: Lang) -> &'a str {
    if lang == Lang::Zh {
        module_chinese_name(name)
    } else {
        name
    }
}

pub(crate) fn module_state_text(state: ModuleState, lang: Lang) -> &'static str {
    match state {
        ModuleState::Running => lang.pick("运行中", "Running"),
        ModuleState::Failed => lang.pick("启动失败", "Failed"),
        ModuleState::Degraded => lang.pick("运行异常", "Degraded"),
        ModuleState::Starting => lang.pick("启动中", "Starting"),
        ModuleState::Stopped => lang.pick("已停止", "Stopped"),
        ModuleState::Disabled => lang.pick("已关闭", "Disabled"),
        ModuleState::Idle => lang.pick("未采集", "Idle"),
    }
}

pub(crate) fn feature_toggle_button_label(enabled: bool, lang: Lang) -> &'static str {
    if enabled {
        lang.pick("关闭", "Disable")
    } else {
        lang.pick("启用", "Enable")
    }
}

pub(crate) fn feature_switch_action_label(feature: &str, enabled: bool, lang: Lang) -> String {
    let name = module_display_name(feature, lang);
    match (lang, enabled) {
        (Lang::Zh, true) => format!("开启{name}"),
        (Lang::Zh, false) => format!("关闭{name}"),
        (Lang::En, true) => format!("Enable {name}"),
        (Lang::En, false) => format!("Disable {name}"),
    }
}

pub(crate) fn rule_kind_label(kind: &str, lang: Lang) -> &'static str {
    match kind.trim().to_ascii_lowercase().as_str() {
        "program" => lang.pick("程序", "Program"),
        "ip" => "IP",
        "policy" => lang.pick("策略", "Policy"),
        _ => lang.pick("其他", "Other"),
    }
}

pub(crate) const CLOSE_ACTION_CHOICES: [Option<CloseAction>; 4] = [
    None,
    Some(CloseAction::MinimizeToTray),
    Some(CloseAction::Close),
    Some(CloseAction::ExitDirectly),
];

pub(crate) fn close_action_choice_label(action: Option<CloseAction>, lang: Lang) -> &'static str {
    match action {
        None => lang.pick("每次询问", "Ask each time"),
        Some(CloseAction::MinimizeToTray) => lang.pick("最小化到托盘", "Minimize to tray"),
        Some(CloseAction::Close) => lang.pick("退出程序（保留确认）", "Exit (confirm first)"),
        Some(CloseAction::ExitDirectly) => lang.pick("退出程序（不再提示）", "Exit directly"),
    }
}

pub(crate) fn rule_action_label(action: &str, lang: Lang) -> &'static str {
    if action.trim().eq_ignore_ascii_case("allow") {
        lang.pick("允许", "Allow")
    } else {
        lang.pick("阻止", "Block")
    }
}

pub(crate) fn rule_direction_label(direction: &str, lang: Lang) -> &'static str {
    match direction.trim().to_ascii_lowercase().as_str() {
        "inbound" => lang.pick("仅入站", "Inbound only"),
        "both" => lang.pick("双向", "Both"),
        _ => lang.pick("仅出站", "Outbound only"),
    }
}

fn program_display_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| path.to_string())
}

pub(crate) fn auto_rule_group(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let name = Path::new(trimmed)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| trimmed.to_string());
    name.chars().take(40).collect()
}

pub(crate) fn collect_rule_groups(rules: &[RuleDto]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut groups = Vec::new();
    for rule in rules {
        let group = rule.group.trim();
        if group.is_empty() {
            continue;
        }
        let key = group.to_ascii_lowercase();
        if seen.insert(key) {
            groups.push(group.to_string());
        }
    }
    groups.sort_by(|a, b| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()));
    groups
}

pub(crate) fn rule_effective_direction(rule: &RuleDto) -> &str {
    if rule.kind.trim().eq_ignore_ascii_case("policy") {
        let direction = rule.direction.trim();
        if direction.is_empty() {
            "outbound"
        } else {
            direction
        }
    } else {
        "outbound"
    }
}

pub(crate) fn rule_matches_filters(
    rule: &RuleDto,
    search: &str,
    action_filter: &str,
    direction_filter: &str,
    group_filter: &str,
    status_filter: &str,
) -> bool {
    if !rule_matches_search(rule, search) {
        return false;
    }
    if !action_filter.trim().is_empty()
        && !rule.action.eq_ignore_ascii_case(action_filter.trim())
    {
        return false;
    }
    if !direction_filter.trim().is_empty()
        && !rule_effective_direction(rule).eq_ignore_ascii_case(direction_filter.trim())
    {
        return false;
    }
    match group_filter.trim() {
        "" => {}
        RULE_GROUP_UNGROUPED => {
            if !rule.group.trim().is_empty() {
                return false;
            }
        }
        group => {
            if !rule.group.trim().eq_ignore_ascii_case(group) {
                return false;
            }
        }
    }
    match status_filter.trim() {
        "enabled" => rule.enabled,
        "disabled" => !rule.enabled,
        _ => true,
    }
}

pub(crate) fn rule_editor_prefill(
    program_path: Option<&str>,
    remote_ip: Option<&str>,
    remote_port: Option<u16>,
) -> RuleEditorState {
    let mut editor = RuleEditorState::default();
    if let Some(path) = program_path.map(str::trim).filter(|path| !path.is_empty()) {
        editor.programs.push(path.to_string());
    }
    if let Some(ip) = remote_ip.map(str::trim).filter(|ip| !ip.is_empty()) {
        if let Ok(parsed) = contracts::parse_ip_range_entry(ip) {
            editor.remote_ips.push(parsed.normalized);
            if let Some(port) = remote_port.filter(|port| *port > 0) {
                editor.port_rows.push(RulePortRow {
                    protocol: "tcp".to_string(),
                    from: port.to_string(),
                    to: String::new(),
                });
            }
        }
    }
    editor
}

pub(crate) fn conflicts_for_rule<'a>(
    rule_name: &str,
    conflicts: &'a [RuleConflictDto],
) -> Vec<&'a RuleConflictDto> {
    conflicts
        .iter()
        .filter(|conflict| {
            conflict.allow_rule.eq_ignore_ascii_case(rule_name.trim())
                || conflict.block_rule.eq_ignore_ascii_case(rule_name.trim())
        })
        .collect()
}

pub(crate) fn rule_event_names(
    has_conflict: bool,
    has_invalid: bool,
    lang: Lang,
) -> Vec<&'static str> {
    let mut names = Vec::new();
    if has_conflict {
        names.push(lang.pick("规则冲突", "Rule conflict"));
    }
    if has_invalid {
        names.push(lang.pick("无效进程", "Invalid process"));
    }
    names
}

pub(crate) fn conflict_rule_detail_rows(
    rule: &RuleDto,
    lang: Lang,
) -> Vec<(&'static str, String)> {
    vec![
        (
            lang.pick("规则名称", "Rule name"),
            rule.name.clone(),
        ),
        (
            lang.pick("动作", "Action"),
            rule_action_label(&rule.action, lang).to_string(),
        ),
        (
            lang.pick("方向", "Direction"),
            rule_direction_label(rule_effective_direction(rule), lang).to_string(),
        ),
        (
            lang.pick("生效软件", "Programs"),
            rule_programs_display(rule, lang),
        ),
        (
            lang.pick("目标 IP", "Remote IPs"),
            rule_ips_display(rule, lang),
        ),
        (
            lang.pick("协议 / 端口", "Protocol / ports"),
            rule_ports_display(rule, lang),
        ),
        (
            lang.pick("分组", "Group"),
            if rule.group.trim().is_empty() {
                "—".to_string()
            } else {
                rule.group.clone()
            },
        ),
        (
            lang.pick("状态", "State"),
            if rule.enabled {
                lang.pick("启用", "Enabled").to_string()
            } else {
                lang.pick("已停用", "Disabled").to_string()
            },
        ),
    ]
}

pub(crate) fn rule_programs_display(rule: &RuleDto, lang: Lang) -> String {
    match rule.kind.trim().to_ascii_lowercase().as_str() {
        "policy" => {
            if rule.all_programs {
                lang.pick("所有软件", "All programs").to_string()
            } else if rule.programs.is_empty() {
                "—".to_string()
            } else {
                rule.programs
                    .iter()
                    .map(|path| program_display_name(path))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        }
        "program" => program_display_name(&rule.value),
        "ip" => lang.pick("所有软件", "All programs").to_string(),
        _ => rule.value.clone(),
    }
}

pub(crate) fn rule_programs_tooltip(rule: &RuleDto, lang: Lang) -> String {
    match rule.kind.trim().to_ascii_lowercase().as_str() {
        "policy" => {
            if rule.all_programs {
                lang.pick("所有软件", "All programs").to_string()
            } else if rule.programs.is_empty() {
                "—".to_string()
            } else {
                rule.programs.join("\n")
            }
        }
        "program" => {
            let value = rule.value.trim();
            if value.is_empty() {
                "—".to_string()
            } else {
                value.to_string()
            }
        }
        "ip" => lang.pick("所有软件", "All programs").to_string(),
        _ => rule.value.clone(),
    }
}

pub(crate) fn rule_ips_display(rule: &RuleDto, lang: Lang) -> String {
    match rule.kind.trim().to_ascii_lowercase().as_str() {
        "policy" => {
            let base = if rule.remote_ips.is_empty() {
                lang.pick("全部 IP", "Any IP").to_string()
            } else {
                rule.remote_ips.join(", ")
            };
            if rule.exclude_ips.is_empty() {
                base
            } else {
                format!(
                    "{}{}{}",
                    base,
                    lang.pick("；排除：", "; excluding: "),
                    rule.exclude_ips.join(", ")
                )
            }
        }
        "ip" => rule.value.clone(),
        _ => rule
            .remote_ip
            .clone()
            .filter(|ip| !ip.trim().is_empty())
            .unwrap_or_else(|| lang.pick("全部 IP", "Any IP").to_string()),
    }
}

pub(crate) fn rule_scope_human(token: &str, lang: Lang) -> String {
    let token = token.trim();
    if token.is_empty() {
        return lang.pick("全部", "Any").to_string();
    }
    let parts: Vec<&str> = token.split('-').collect();
    if parts.len() >= 3 {
        let protocol = parts[0].to_ascii_uppercase();
        let from = parts[1];
        let to = parts[2];
        if from == to {
            return format!("{protocol} {from}");
        }
        return format!("{protocol} {from}-{to}");
    }
    token.to_string()
}

pub(crate) fn rule_ports_display(rule: &RuleDto, lang: Lang) -> String {
    if rule.kind.trim().eq_ignore_ascii_case("policy") {
        if rule.scopes.is_empty() {
            lang.pick("全部", "Any").to_string()
        } else {
            rule.scopes
                .iter()
                .map(|token| rule_scope_human(token, lang))
                .collect::<Vec<_>>()
                .join(", ")
        }
    } else {
        rule_scope_human(&rule.scope, lang)
    }
}

pub(crate) fn rule_ip_row_valid(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    contracts::parse_ip_range_entry(trimmed).is_ok()
}

pub(crate) fn collect_rule_ips_named(rows: &[String], field: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let trimmed = row.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = contracts::parse_ip_range_entry(trimmed)
            .map_err(|err| format!("第 {} 个{field}：{err}", index + 1))?;
        if !out.contains(&parsed.normalized) {
            out.push(parsed.normalized);
        }
    }
    Ok(out)
}

pub(crate) fn rule_policy_request_from_editor(
    editor: &RuleEditorState,
) -> Result<RulePolicyRequest, String> {
    let scopes = collect_rule_scopes(&editor.port_rows)?;
    let remote_ips = collect_rule_ips_named(&editor.remote_ips, "目标 IP")?;
    let exclude_ips = collect_rule_ips_named(&editor.exclude_ips, "排除 IP")?;
    Ok(RulePolicyRequest {
        replace_name: editor.replace_name.clone(),
        name: if editor.name.trim().is_empty() {
            None
        } else {
            Some(editor.name.trim().to_string())
        },
        comment: if editor.comment.trim().is_empty() {
            None
        } else {
            Some(editor.comment.trim().to_string())
        },
        action: editor.action.clone(),
        direction: editor.direction.clone(),
        all_programs: editor.all_programs,
        programs: if editor.all_programs {
            Vec::new()
        } else {
            editor.programs.clone()
        },
        remote_ips,
        exclude_ips,
        scopes,
        expiry: Some("permanent".to_string()),
        group: editor.group.trim().to_string(),
    })
}

pub(crate) fn rule_port_row_validation(row: &RulePortRow) -> Result<Option<String>, String> {
    let from_text = row.from.trim();
    let to_text = row.to.trim();
    if from_text.is_empty() && to_text.is_empty() {
        return Ok(None);
    }
    if from_text.is_empty() {
        return Err("端口起始值不能为空。".to_string());
    }
    let from: u16 = from_text
        .parse()
        .map_err(|_| format!("端口不合法：{from_text}"))?;
    let to: u16 = if to_text.is_empty() {
        from
    } else {
        to_text
            .parse()
            .map_err(|_| format!("端口不合法：{to_text}"))?
    };
    if from == 0 || to == 0 || from > to {
        return Err(format!("端口范围不合法：{from_text}-{to_text}"));
    }
    let protocol = if row.protocol.eq_ignore_ascii_case("udp") {
        "udp"
    } else {
        "tcp"
    };
    Ok(Some(format!("{protocol}-{from}-{to}")))
}

pub(crate) fn rule_port_row_valid(row: &RulePortRow) -> bool {
    rule_port_row_validation(row).is_ok()
}

pub(crate) fn collect_rule_scopes(rows: &[RulePortRow]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let Some(encoded) = rule_port_row_validation(row)
            .map_err(|err| format!("第 {} 个端口项：{err}", index + 1))?
        else {
            continue;
        };
        if !out.contains(&encoded) {
            out.push(encoded);
        }
    }
    Ok(out)
}

pub(crate) fn port_rows_from_scopes(scopes: &[String]) -> Vec<RulePortRow> {
    scopes
        .iter()
        .filter_map(|token| {
            let parts: Vec<&str> = token.split('-').collect();
            if parts.len() < 3 {
                return None;
            }
            Some(RulePortRow {
                protocol: parts[0].to_ascii_lowercase(),
                from: parts[1].to_string(),
                to: if parts[1] == parts[2] {
                    String::new()
                } else {
                    parts[2].to_string()
                },
            })
        })
        .collect()
}

pub(crate) fn load_rule_editor(editor: &mut RuleEditorState, rule: &RuleDto) {
    editor.tab = RuleEditorTab::General;
    editor.replace_name = Some(rule.name.clone());
    editor.name = rule.name.clone();
    editor.comment = rule.comment.clone();
    editor.action = if rule.action.eq_ignore_ascii_case("block") {
        "block".to_string()
    } else {
        "allow".to_string()
    };
    let kind = rule.kind.trim().to_ascii_lowercase();
    match kind.as_str() {
        "program" => {
            editor.direction = "outbound".to_string();
            editor.all_programs = false;
            editor.programs = if rule.value.trim().is_empty() {
                Vec::new()
            } else {
                vec![rule.value.clone()]
            };
            editor.remote_ips = rule
                .remote_ip
                .clone()
                .filter(|ip| !ip.trim().is_empty())
                .into_iter()
                .collect();
            editor.exclude_ips = Vec::new();
            let scope = rule.scope.trim();
            editor.port_rows = if scope.is_empty() {
                Vec::new()
            } else {
                port_rows_from_scopes(&[scope.to_string()])
            };
        }
        "ip" => {
            editor.direction = "outbound".to_string();
            editor.all_programs = true;
            editor.programs = Vec::new();
            editor.remote_ips = vec![rule.value.clone()];
            editor.exclude_ips = Vec::new();
            editor.port_rows = Vec::new();
        }
        _ => {
            editor.direction = if rule.direction.trim().is_empty() {
                "outbound".to_string()
            } else {
                rule.direction.clone()
            };
            editor.all_programs = rule.all_programs;
            editor.programs = rule.programs.clone();
            editor.remote_ips = rule.remote_ips.clone();
            editor.exclude_ips = rule.exclude_ips.clone();
            editor.port_rows = port_rows_from_scopes(&rule.scopes);
        }
    }
    editor.group = rule.group.clone();
    editor.custom_group = false;
}

pub(crate) fn rule_matches_search(rule: &RuleDto, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let fields = [
        rule.name.clone(),
        rule.kind.clone(),
        rule.value.clone(),
        rule.action.clone(),
        rule.scope.clone(),
        rule.group.clone(),
        rule.remote_ip.clone().unwrap_or_default(),
        rule.programs.join(" "),
        rule.remote_ips.join(" "),
        rule.exclude_ips.join(" "),
        rule.scopes.join(" "),
        rule.direction.clone(),
    ];
    fields
        .iter()
        .any(|field| field.to_ascii_lowercase().contains(&query))
}

pub(crate) fn severity_color(severity: &str) -> egui::Color32 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => TRAFFIC_WARN_COLOR,
        "medium" => TRAFFIC_CAUTION_COLOR,
        "low" | "info" => TRAFFIC_OK_COLOR,
        _ => egui::Color32::GRAY,
    }
}

pub(crate) fn ids_sensitivity_label(value: &str, lang: Lang) -> &'static str {
    if value.eq_ignore_ascii_case("conservative") {
        lang.pick("保守", "Conservative")
    } else {
        lang.pick("标准", "Standard")
    }
}

/// IDS 规则中文名：界面只展示中文，规则代号保留在悬浮提示里。
pub(crate) fn ids_rule_label(rule_id: &str, rule_name: &str, lang: Lang) -> String {
    let text: &str = match rule_id.trim().to_ascii_lowercase().as_str() {
        "beaconing" => lang.pick("周期性外联", "Periodic beaconing"),
        "scan" => lang.pick("端口扫描", "Port scan"),
        "lateral" => lang.pick("横向移动", "Lateral movement"),
        "dns" => lang.pick("DNS 异常", "DNS anomaly"),
        "ioc" => lang.pick("威胁情报命中", "Threat intel match"),
        _ => {
            let name = rule_name.trim();
            if name.is_empty() {
                rule_id.trim()
            } else {
                name
            }
        }
    };
    text.to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IocPanelState {
    Hidden,
    IdsDisabled,
    RuleDisabled,
    MissingFile,
    NoEntries,
}

pub(crate) fn ioc_panel_state(status: &IdsStatusDto) -> IocPanelState {
    if status.ioc_loaded {
        return IocPanelState::Hidden;
    }
    if !status.enabled {
        return IocPanelState::IdsDisabled;
    }
    if !status.ioc_enabled {
        return IocPanelState::RuleDisabled;
    }
    if status.ioc_file_exists {
        IocPanelState::NoEntries
    } else {
        IocPanelState::MissingFile
    }
}

pub(crate) fn antiscan_sensitivity_label(value: &str, lang: Lang) -> &'static str {
    if value.eq_ignore_ascii_case("conservative") {
        lang.pick("保守（阈值更严，误报少）", "Conservative (stricter, fewer false positives)")
    } else {
        lang.pick("标准（较灵敏，默认）", "Standard (sensitive, default)")
    }
}

/// 反扫描状态条只保留一个状态项：采集中 > 已启用 > 未启用。
pub(crate) fn antiscan_status_text(enabled: bool, collecting: bool, lang: Lang) -> &'static str {
    if collecting {
        lang.pick("采集中", "Collecting")
    } else if enabled {
        lang.pick("已启用", "Enabled")
    } else {
        lang.pick("未启用", "Disabled")
    }
}

pub(crate) fn ids_suppress_duration_label(index: usize, lang: Lang) -> &'static str {
    match index {
        0 => lang.pick("1 小时", "1 hour"),
        1 => lang.pick("24 小时", "24 hours"),
        _ => lang.pick("永久", "Permanent"),
    }
}

pub(crate) fn ids_alert_unread(status: &str) -> bool {
    let status = status.trim();
    status.is_empty() || status.eq_ignore_ascii_case("new")
}

pub(crate) fn ids_alert_status_label(status: &str, lang: Lang) -> &'static str {
    let status = status.trim();
    if status.is_empty() || status.eq_ignore_ascii_case("new") {
        lang.pick("未读", "New")
    } else if status.eq_ignore_ascii_case("ack")
        || status.eq_ignore_ascii_case("acked")
        || status.eq_ignore_ascii_case("acknowledged")
    {
        lang.pick("已读", "Acked")
    } else if status.eq_ignore_ascii_case("suppressed") {
        lang.pick("已抑制", "Suppressed")
    } else {
        lang.pick("其它", "Other")
    }
}

pub(crate) fn ids_alert_matches(alert: &IdsAlertDto, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let rule_label = ids_rule_label(&alert.rule_id, &alert.rule_name, Lang::Zh).to_lowercase();
    if rule_label.contains(&query) {
        return true;
    }
    let fields: [&str; 10] = [
        &alert.id,
        &alert.rule_id,
        &alert.rule_name,
        &alert.process_name,
        alert.process_path.as_deref().unwrap_or(""),
        &alert.target,
        &alert.evidence,
        &alert.status,
        alert.remote_address.as_deref().unwrap_or(""),
        alert.protocol.as_deref().unwrap_or(""),
    ];
    fields
        .iter()
        .any(|field| field.to_ascii_lowercase().contains(&query))
        || alert.pid.to_string().contains(&query)
}

pub(crate) fn filtered_ids_alerts<'a>(
    alerts: &'a [IdsAlertDto],
    query: &str,
    only_unread: bool,
) -> Vec<&'a IdsAlertDto> {
    alerts
        .iter()
        .filter(|alert| {
            (!only_unread || ids_alert_unread(&alert.status)) && ids_alert_matches(alert, query)
        })
        .collect()
}

pub(crate) fn network_capture_device_label(device: &NetworkCaptureDeviceDto) -> String {
    let name = device.name.trim();
    if name.is_empty() {
        device.device.trim().to_string()
    } else {
        name.to_string()
    }
}

pub(crate) fn network_capture_selected_label(
    selected: &str,
    devices: &[NetworkCaptureDeviceDto],
    lang: Lang,
) -> String {
    let selected = selected.trim();
    if selected.is_empty() {
        return lang.pick("自动选择", "Automatic").to_string();
    }
    if let Some(device) = devices.iter().find(|device| {
        device.device.eq_ignore_ascii_case(selected) || device.name.eq_ignore_ascii_case(selected)
    }) {
        return network_capture_device_label(device);
    }
    if lang == Lang::Zh {
        format!("不可用设备（{selected}）")
    } else {
        format!("Unavailable device ({selected})")
    }
}

pub(crate) fn is_missing_rules_error_message(message: &str) -> bool {
    let text = message.trim();
    text.contains("missing rules file")
        || text.contains("missing full rules file")
        || text.contains("no rule files")
}

pub(crate) fn network_missing_rules_toast(
    lang: Lang,
    rules_ready: bool,
    rules_dir: &str,
    missing_rule_files: &[String],
) -> String {
    let title = if rules_ready {
        lang.pick(
            "部分 Suricata 规则分类缺失：",
            "Some Suricata rule categories missing: ",
        )
    } else {
        lang.pick(
            "缺少 Suricata 规则文件：",
            "Suricata rule files missing: ",
        )
    };
    let dir = rules_dir.trim();
    let mut message = format!("{title}{dir}");
    let missing: Vec<&str> = missing_rule_files
        .iter()
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
        .collect();
    if !missing.is_empty() {
        message.push_str(&format!(" ({})", missing.join(", ")));
    }
    message
}

pub(crate) fn download_percent(received: u64, total: u64) -> Option<u32> {
    if total == 0 {
        return None;
    }
    let percent = (u128::from(received.min(total)) * 100 / u128::from(total)) as u32;
    Some(percent.min(100))
}

pub(crate) fn rules_download_button_label(
    lang: Lang,
    state: Option<RulesDownloadSnapshot>,
) -> String {
    let Some(state) = state else {
        return lang
            .pick(
                "自动下载并安装 ET Open 规则",
                "Download and install ET Open rules",
            )
            .to_string();
    };
    if state.installing {
        return lang
            .pick("正在安装 ET Open 规则…", "Installing ET Open rules…")
            .to_string();
    }
    let received = format_bytes(state.received);
    match state.total.and_then(|total| download_percent(state.received, total).map(|p| (p, total))) {
        Some((percent, total)) if lang == Lang::Zh => format!(
            "正在下载 ET Open 规则… {percent}%（{received} / {}）",
            format_bytes(total)
        ),
        Some((percent, total)) => format!(
            "Downloading ET Open rules… {percent}% ({received} / {})",
            format_bytes(total)
        ),
        None if lang == Lang::Zh => format!("正在下载 ET Open 规则… {received}"),
        None => format!("Downloading ET Open rules… {received}"),
    }
}

pub(crate) fn network_category_label(category: &str, lang: Lang) -> &'static str {
    match category {
        "malware" => lang.pick("恶意软件", "Malware"),
        "exploit" => lang.pick("漏洞利用", "Exploit"),
        "dns" => "DNS",
        "ja3" => "JA3",
        "coinminer" => lang.pick("挖矿", "Coinminer"),
        "phishing" => lang.pick("钓鱼", "Phishing"),
        "web_client" => lang.pick("Web 客户端", "Web client"),
        _ => lang.pick("其他", "Other"),
    }
}

pub(crate) fn network_profile_label(profile: &str, lang: Lang) -> &'static str {
    match profile {
        "standard" => lang.pick("标准", "Standard"),
        "full" => lang.pick("全量", "Full"),
        _ => lang.pick("精选", "Curated"),
    }
}

pub(crate) fn network_block_kind_label(kind: &str, lang: Lang) -> &'static str {
    match kind {
        "ip" => "IP",
        "connection" => lang.pick("连接", "Connection"),
        _ => lang.pick("IP:端口", "IP:port"),
    }
}

pub(crate) fn network_alert_category(alert: &NetworkAlertDto) -> &str {
    let rule_category = alert.rule_category.trim();
    if rule_category.is_empty() {
        alert.category.trim()
    } else {
        rule_category
    }
}

pub(crate) fn network_alert_matches(alert: &NetworkAlertDto, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let fields: [&str; 14] = [
        &alert.id,
        &alert.signature,
        &alert.category,
        &alert.rule_category,
        &alert.protocol,
        &alert.app_proto,
        &alert.local_address,
        &alert.remote_address,
        &alert.process_name,
        alert.process_path.as_deref().unwrap_or(""),
        &alert.evidence,
        &alert.status,
        &alert.block_state,
        &alert.severity,
    ];
    fields
        .iter()
        .any(|field| field.to_ascii_lowercase().contains(&query))
        || alert.pid.to_string().contains(&query)
        || alert.remote_port.to_string().contains(&query)
}

pub(crate) fn filtered_network_alerts<'a>(
    alerts: &'a [NetworkAlertDto],
    query: &str,
    min_confidence: i32,
    category_filter: &str,
) -> Vec<&'a NetworkAlertDto> {
    alerts
        .iter()
        .filter(|alert| {
            let confidence_ok = min_confidence <= 0 || alert.confidence >= min_confidence;
            let category = network_alert_category(alert);
            let category_ok = if category_filter.is_empty() {
                true
            } else if category_filter == NETWORK_UNCATEGORIZED {
                category.is_empty()
            } else {
                category.eq_ignore_ascii_case(category_filter)
            };
            confidence_ok && category_ok && network_alert_matches(alert, query)
        })
        .collect()
}

pub(crate) fn network_block_target_for(alert: &NetworkAlertDto, kind: &str) -> Option<String> {
    let remote = alert.remote_address.trim();
    if remote.is_empty() {
        return None;
    }
    match kind {
        "ip" => Some(remote.to_string()),
        "connection" => {
            let local = alert.local_address.trim();
            if local.is_empty() {
                Some(format_remote(Some(remote), alert.remote_port))
            } else {
                Some(format!(
                    "{} -> {}",
                    format_remote(Some(local), alert.local_port),
                    format_remote(Some(remote), alert.remote_port)
                ))
            }
        }
        _ => Some(format_remote(Some(remote), alert.remote_port)),
    }
}

pub(crate) fn incidents_query_params(status_filter: &str, story_filter: &str, min_confidence: i32) -> Value {
    let mut map = serde_json::Map::new();
    let status = status_filter.trim();
    if !status.is_empty() && status != "all" {
        map.insert("status".to_string(), Value::String(status.to_string()));
    }
    let story = story_filter.trim();
    if !story.is_empty() && story != "all" {
        map.insert("story".to_string(), Value::String(story.to_string()));
    }
    if min_confidence > 0 {
        map.insert("minConfidence".to_string(), json!(min_confidence));
    }
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

pub(crate) fn filtered_incidents<'a>(
    incidents: &'a [IncidentDto],
    search: &str,
    status_filter: &str,
    story_filter: &str,
    min_confidence: i32,
) -> Vec<&'a IncidentDto> {
    let query = search.trim().to_ascii_lowercase();
    incidents
        .iter()
        .filter(|incident| {
            let status_ok = status_filter.trim().is_empty()
                || status_filter == "all"
                || incident.status.eq_ignore_ascii_case(status_filter);
            let story_ok = story_filter.trim().is_empty()
                || story_filter == "all"
                || incident.story.eq_ignore_ascii_case(story_filter);
            let confidence_ok = min_confidence <= 0 || incident.confidence >= min_confidence;
            let search_ok = query.is_empty()
                || incident.title.to_ascii_lowercase().contains(&query)
                || incident.story.to_ascii_lowercase().contains(&query);
            status_ok && story_ok && confidence_ok && search_ok
        })
        .collect()
}

pub(crate) fn detect_new_active_incidents(
    incidents: &[IncidentDto],
    seen: &mut HashSet<i64>,
) -> Option<IncidentDto> {
    let mut newest: Option<IncidentDto> = None;
    for incident in incidents {
        if incident.status.eq_ignore_ascii_case("active")
            && incident.confidence >= INCIDENT_ALERT_CONFIDENCE
            && seen.insert(incident.id)
        {
            newest = Some(incident.clone());
        }
    }
    newest
}

pub(crate) fn incident_status_label(value: &str, lang: Lang) -> &'static str {
    match value.trim() {
        "active" => lang.pick("活动", "Active"),
        "resolved" => lang.pick("已解决", "Resolved"),
        "dismissed" => lang.pick("已忽略", "Dismissed"),
        "all" | "" => lang.pick("全部", "All"),
        _ => lang.pick("其它", "Other"),
    }
}

pub(crate) fn incident_running_text(enabled: bool, started: bool, lang: Lang) -> &'static str {
    if !enabled {
        lang.pick("未启用", "Disabled")
    } else if started {
        lang.pick("已启用", "Enabled")
    } else {
        lang.pick("未启动", "Not started")
    }
}

pub(crate) fn incident_story_label(value: &str, lang: Lang) -> &'static str {
    match value.trim() {
        "script_delivery" => lang.pick("脚本投递", "Script delivery"),
        "lolbin_c2" => "LOLBin C2",
        "block_evasion" => lang.pick("阻断规避", "Block evasion"),
        "all" | "" => lang.pick("全部", "All"),
        _ => lang.pick("其它", "Other"),
    }
}

pub(crate) fn incident_verdict_label(value: &str, lang: Lang) -> &'static str {
    match value.trim() {
        "false_positive" => lang.pick("标记误报", "False positive"),
        "resolved" => lang.pick("已解决", "Resolved"),
        "allowed" => lang.pick("允许", "Allow"),
        "blocked" => lang.pick("阻断", "Block"),
        _ => lang.pick("其它", "Other"),
    }
}

pub(crate) fn format_incident_node(node: &contracts::IncidentNodeDto, lang: Lang) -> String {
    let mut parts: Vec<String> = Vec::new();
    let kind = if node.kind.trim().is_empty() {
        "node"
    } else {
        node.kind.as_str()
    };
    parts.push(format!("#{} {}", node.id, kind));
    if node.observed_unix_ms > 0 {
        parts.push(format_local_time(node.observed_unix_ms));
    }
    if !node.source.trim().is_empty() {
        parts.push(node.source.clone());
    }
    let process = match node
        .exe_path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
    {
        Some(path) => format!("{path} (PID {})", node.pid),
        None => format!("PID {}", node.pid),
    };
    parts.push(process);
    let remote = format_remote(node.remote.as_deref(), node.remote_port);
    if remote != "-" {
        parts.push(format!("{} {remote}", lang.pick("远端", "remote")));
    }
    if let Some(domain) = node
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
    {
        parts.push(format!("{} {domain}", lang.pick("域名", "domain")));
    }
    if let Some(signature) = node
        .signature_id
        .as_deref()
        .map(str::trim)
        .filter(|signature| !signature.is_empty())
    {
        parts.push(format!("{} {signature}", lang.pick("签名", "sig")));
    }
    if let Some(category) = node
        .category
        .as_deref()
        .map(str::trim)
        .filter(|category| !category.is_empty())
    {
        parts.push(format!("{} {category}", lang.pick("分类", "category")));
    }
    parts.push(format!(
        "{} {}",
        lang.pick("置信度", "conf"),
        node.confidence
    ));
    if !node.verdict.trim().is_empty() && !node.verdict.eq_ignore_ascii_case("none") {
        parts.push(format!("verdict={}", node.verdict));
    }
    if node.uncertain {
        parts.push(lang.pick("不确定", "uncertain").to_string());
    }
    parts.join(" | ")
}

pub(crate) fn incident_timeline_text(incident: &IncidentDto, lang: Lang) -> String {
    if incident.nodes.is_empty() {
        return lang.pick("暂无节点。", "No nodes.").to_string();
    }
    let mut nodes: Vec<&contracts::IncidentNodeDto> = incident.nodes.iter().collect();
    nodes.sort_by(|a, b| {
        a.observed_unix_ms
            .cmp(&b.observed_unix_ms)
            .then(a.id.cmp(&b.id))
    });
    nodes
        .iter()
        .map(|node| format_incident_node(node, lang))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn incident_tree_text(incident: &IncidentDto, lang: Lang) -> String {
    if incident.nodes.is_empty() {
        return lang.pick("暂无节点。", "No nodes.").to_string();
    }
    let nodes_by_id: HashMap<i64, &contracts::IncidentNodeDto> =
        incident.nodes.iter().map(|node| (node.id, node)).collect();
    let mut children: HashMap<i64, Vec<i64>> = HashMap::new();
    let mut has_parent: HashSet<i64> = HashSet::new();
    for edge in &incident.edges {
        if edge.relation.eq_ignore_ascii_case("spawned")
            && nodes_by_id.contains_key(&edge.from_node_id)
            && nodes_by_id.contains_key(&edge.to_node_id)
        {
            children
                .entry(edge.from_node_id)
                .or_default()
                .push(edge.to_node_id);
            has_parent.insert(edge.to_node_id);
        }
    }
    for kids in children.values_mut() {
        kids.sort_by_key(|id| {
            nodes_by_id
                .get(id)
                .map(|node| (node.observed_unix_ms, *id))
                .unwrap_or((0, *id))
        });
        kids.dedup();
    }
    let mut roots: Vec<i64> = incident
        .nodes
        .iter()
        .filter(|node| !has_parent.contains(&node.id))
        .map(|node| node.id)
        .collect();
    roots.sort_by_key(|id| {
        nodes_by_id
            .get(id)
            .map(|node| (node.observed_unix_ms, *id))
            .unwrap_or((0, *id))
    });

    let mut lines: Vec<String> = Vec::new();
    let mut visited: HashSet<i64> = HashSet::new();
    let mut stack: Vec<(i64, usize)> = roots.into_iter().rev().map(|id| (id, 0)).collect();
    while let Some((id, depth)) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        let Some(node) = nodes_by_id.get(&id) else {
            continue;
        };
        lines.push(format!(
            "{}{}",
            "  ".repeat(depth),
            format_incident_node(node, lang)
        ));
        if let Some(kids) = children.get(&id) {
            for kid in kids.iter().rev() {
                stack.push((*kid, depth + 1));
            }
        }
    }
    // 未通过 spawned 边连到根节点的节点按时间顺序补在末尾。
    let mut remaining: Vec<&contracts::IncidentNodeDto> = incident
        .nodes
        .iter()
        .filter(|node| !visited.contains(&node.id))
        .collect();
    remaining.sort_by_key(|node| (node.observed_unix_ms, node.id));
    for node in remaining {
        lines.push(format_incident_node(node, lang));
    }
    lines.join("\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IncidentExportFormat {
    Json,
    Markdown,
}

pub(crate) fn export_incident_file(
    incident: &IncidentDto,
    local_data_dir: &Path,
    format: IncidentExportFormat,
) -> Result<PathBuf, String> {
    let dir = local_data_dir.join("exports");
    std::fs::create_dir_all(&dir).map_err(|err| format!("创建导出目录失败: {err}"))?;
    let (content, extension) = match format {
        IncidentExportFormat::Json => (
            incidents::export_incident_json(incident)
                .map_err(|err| format!("导出 JSON 失败: {err}"))?,
            "json",
        ),
        IncidentExportFormat::Markdown => (incidents::export_incident_markdown(incident), "md"),
    };
    let path = dir.join(format!("incident-{}.{extension}", incident.id));
    std::fs::write(&path, content)
        .map_err(|err| format!("写入导出文件失败 {}: {err}", path.display()))?;
    Ok(path)
}

pub(crate) fn parse_allow_list(input: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in input.split(['\n', '\r', ',', ';', '，', '；']) {
        let item = token.trim();
        if item.is_empty() {
            continue;
        }
        if !out
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(item))
        {
            out.push(item.to_string());
        }
    }
    out
}

pub(crate) fn allow_list_join(entries: &[String]) -> String {
    entries.join("\n")
}

/// 追加允许名单条目：按分隔符拆分、去空、大小写不敏感去重；没有新增返回 None。
pub(crate) fn allow_list_added(entries: &[String], value: &str) -> Option<Vec<String>> {
    let additions = parse_allow_list(value);
    if additions.is_empty() {
        return None;
    }
    let mut out = entries.to_vec();
    let mut added = false;
    for item in additions {
        if !out.iter().any(|existing| existing.eq_ignore_ascii_case(&item)) {
            out.push(item);
            added = true;
        }
    }
    added.then_some(out)
}

pub(crate) fn allow_list_removed(entries: &[String], index: usize) -> Vec<String> {
    let mut out = entries.to_vec();
    if index < out.len() {
        out.remove(index);
    }
    out
}

/// 允许名单在设置项里的展示文本：条数 + 前几项预览，没有条目时提示点击管理。
pub(crate) fn allow_list_summary(entries: &[String], lang: Lang) -> String {
    const PREVIEW: usize = 3;
    if entries.is_empty() {
        return lang.pick("未设置，点击管理", "None, click to manage").to_string();
    }
    let preview: Vec<&str> = entries
        .iter()
        .take(PREVIEW)
        .map(|entry| entry.as_str())
        .collect();
    let mut text = preview.join(lang.pick("、", ", "));
    if entries.len() > PREVIEW {
        text.push('…');
    }
    format!(
        "{} {} · {text}",
        entries.len(),
        lang.pick("项", "entries")
    )
}

/// 反扫描写命令要求提交完整设置：在现有设置上追加一条允许名单来源。
/// 来源为空或已在名单里时返回 None，菜单据此禁用操作。
pub(crate) fn antiscan_allow_list_params(
    settings: &AntiScanSettingsDto,
    source_ip: &str,
) -> Option<Value> {
    let allow_list = allow_list_added(&settings.allow_list, source_ip)?;
    Some(json!({
        "enabled": settings.enabled,
        "sensitivity": settings.sensitivity,
        "detectUdp": settings.detect_udp,
        "detectIcmp": settings.detect_icmp,
        "autoBlock": settings.auto_block,
        "blockTtlMinutes": settings.block_ttl_minutes,
        "allowList": allow_list,
    }))
}

pub(crate) fn lang_tray_tooltip(lang: Lang, new_program: bool, incident: bool) -> &'static str {
    match (new_program, incident) {
        (true, true) => lang.pick(
            "WinAppGuard - 新程序与事件链提醒",
            "WinAppGuard - New program & incident alerts",
        ),
        (true, false) => lang.pick(
            "WinAppGuard - 新程序联网提醒",
            "WinAppGuard - New program alert",
        ),
        (false, true) => lang.pick(
            "WinAppGuard - 新事件链提醒",
            "WinAppGuard - New incident alert",
        ),
        (false, false) => "WinAppGuard",
    }
}

pub(crate) fn signature_label(status: SignatureStatus, lang: Lang) -> &'static str {
    match status {
        SignatureStatus::Verified => lang.pick("已签名", "Signed"),
        SignatureStatus::Unsigned => lang.pick("未签名", "Unsigned"),
        SignatureStatus::Invalid(_) => lang.pick("签名无效", "Invalid"),
        SignatureStatus::Error(_) => lang.pick("无法检查", "Error"),
    }
}

pub(crate) fn company_tooltip<'a>(
    path: &str,
    companies: &'a HashMap<String, Option<String>>,
) -> Option<&'a str> {
    companies
        .get(path)
        .and_then(|value| value.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

pub(crate) fn signature_cell_text(
    signatures: &HashMap<String, SignatureStatus>,
    path: &str,
    lang: Lang,
) -> &'static str {
    if path.trim().is_empty() {
        return lang.pick("进程受保护，无法检查", "Protected process; cannot verify");
    }
    match signatures.get(path) {
        Some(status) => signature_label(*status, lang),
        None => lang.pick("检查中…", "Checking…"),
    }
}

pub(crate) fn tcp_state_label(state: TcpState, lang: Lang) -> &'static str {
    match state {
        TcpState::Closed => lang.pick("已关闭", "Closed"),
        TcpState::Listen => lang.pick("监听", "Listen"),
        TcpState::SynSent => lang.pick("同步已发送", "SYN sent"),
        TcpState::SynReceived => lang.pick("同步已接收", "SYN received"),
        TcpState::Established => lang.pick("已建立", "Established"),
        TcpState::FinWait1 => lang.pick("等待关闭 1", "FIN wait 1"),
        TcpState::FinWait2 => lang.pick("等待关闭 2", "FIN wait 2"),
        TcpState::CloseWait => lang.pick("等待关闭", "Close wait"),
        TcpState::Closing => lang.pick("关闭中", "Closing"),
        TcpState::LastAck => lang.pick("最后确认", "Last ACK"),
        TcpState::TimeWait => lang.pick("时间等待", "Time wait"),
        TcpState::DeleteTcb => lang.pick("删除 TCB", "Delete TCB"),
        TcpState::Unknown(_) => lang.pick("未知", "Unknown"),
    }
}

pub(crate) fn blockable_target_ip(ip: IpAddr) -> Option<String> {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        None
    } else {
        Some(ip.to_string())
    }
}

pub(crate) fn summary_context_target_ip(summary: &crate::p1::ProgramSummary) -> Option<String> {
    let mut ips: Vec<String> = Vec::new();
    for endpoint in &summary.remote_endpoints {
        let ip = endpoint
            .parse::<SocketAddr>()
            .ok()
            .map(|addr| addr.ip())
            .or_else(|| {
                endpoint
                    .trim()
                    .trim_matches(|c| c == '[' || c == ']')
                    .parse::<IpAddr>()
                    .ok()
            });
        let Some(ip) = ip else {
            continue;
        };
        let Some(target) = blockable_target_ip(ip) else {
            continue;
        };
        if !ips.iter().any(|existing| existing == &target) {
            ips.push(target);
        }
    }
    if ips.len() == 1 {
        ips.pop()
    } else {
        None
    }
}

pub(crate) fn permission_filter_label(filter: &str, lang: Lang) -> &'static str {
    match filter {
        "allowed" => lang.pick("已允许", "Allowed"),
        "all" => lang.pick("全部", "All"),
        _ => lang.pick("被禁止", "Blocked"),
    }
}

pub(crate) fn program_state_label(state: &str, lang: Lang) -> &'static str {
    match state {
        "pending" => lang.pick("等待审批", "Pending"),
        "blocked" => lang.pick("已禁止", "Blocked"),
        "allowed" => lang.pick("已允许", "Allowed"),
        _ => lang.pick("仅观察", "Observed"),
    }
}

pub(crate) fn ip_privacy_notice(lang: Lang) -> &'static str {
    lang.pick(
        "隐私提示：开启后，程序只会把公网 IP 发送到 ipwho.is:443（HTTPS，查询地理位置/运营商/经纬度）与 whois.cymru.com:43（TCP，查询 ASN/网段）；私有、回环、链路本地、组播等地址绝不会发送。地图在本地离线绘制，不产生额外请求。默认关闭，关闭时不会产生任何网络流量。",
        "Privacy: when enabled, only public IPs are sent to ipwho.is:443 (HTTPS, for geolocation/ISP/coordinates) and whois.cymru.com:43 (TCP, for ASN/prefix); private, loopback, link-local and multicast addresses are never sent. The map is drawn locally offline with no extra requests. Off by default with zero network traffic.",
    )
}

pub(crate) fn service_offline_help(lang: Lang) -> &'static str {
    lang.pick(
        "防火墙规则由后台服务 WinAppGuardSvc 执行。服务可能被手动停止、异常退出或尚未安装。\n点击“启动服务”可直接尝试重新启动（会请求管理员权限）。\n若提示服务未安装，请重新运行 WinAppGuard 安装程序；若服务反复离线，可查看设置页中的服务日志目录排查原因。",
        "Firewall rules are enforced by the WinAppGuardSvc background service. It may have been stopped, crashed, or not installed.\nClick \"Start service\" to try starting it directly (administrator permission is requested).\nIf the service is not installed, run the WinAppGuard installer again; if it keeps going offline, check the service log directory shown on the Settings page.",
    )
}

pub(crate) struct ConfigExportSnapshot<'a> {
    pub language: &'a str,
    pub theme_mode: &'a str,
    pub ip_geolocation_enabled: bool,
    pub close_action: Option<&'a str>,
    pub autostart_enabled: bool,
    pub run_as_admin_enabled: bool,
    pub firewall_enabled: bool,
    pub firewall_allow_lan: bool,
    pub rules_allow_json: Option<&'a str>,
    pub rules_block_json: Option<&'a str>,
    pub exported_utc: &'a str,
    pub app_version: &'a str,
    pub warnings: Vec<String>,
}

pub(crate) fn config_export_file_name(timestamp: &str) -> String {
    let sanitized: String = timestamp
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    format!("winappguard-export-{sanitized}.json")
}

pub(crate) fn ensure_json_extension(path: &Path) -> PathBuf {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        path.to_path_buf()
    } else {
        let mut value = path.as_os_str().to_os_string();
        value.push(".json");
        PathBuf::from(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportedConfig {
    pub language: String,
    pub theme_mode: ThemeMode,
    pub ip_geolocation_enabled: bool,
    pub close_action: Option<CloseAction>,
    pub autostart_enabled: bool,
    pub run_as_admin: bool,
    pub firewall_enabled: bool,
    pub firewall_allow_lan: bool,
    pub rules_allow_json: Option<String>,
    pub rules_block_json: Option<String>,
}

pub(crate) fn parse_config_export(json: &str) -> Result<ImportedConfig, String> {
    let root: Value = serde_json::from_str(json).map_err(|err| format!("无法解析导出文件: {err}"))?;
    let format = root
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("");
    if format != "WinAppGuard.Export" {
        return Err("文件格式不是 WinAppGuard.Export。".to_string());
    }
    let version = root.get("version").and_then(Value::as_u64).unwrap_or(0);
    if version != 1 {
        return Err(format!("不支持的导出文件版本：{version}"));
    }
    let config = root
        .get("config")
        .and_then(Value::as_object)
        .ok_or_else(|| "导出文件缺少 config 配置。".to_string())?;
    let language = config
        .get("language")
        .and_then(Value::as_str)
        .unwrap_or("zh")
        .to_string();
    let theme_mode = match config.get("themeMode").and_then(Value::as_str) {
        Some("light") => ThemeMode::Light,
        Some("dark") => ThemeMode::Dark,
        _ => ThemeMode::Auto,
    };
    let ip_geolocation_enabled = config
        .get("ipGeolocationEnabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let close_action = match config.get("closeAction").and_then(Value::as_str) {
        Some("minimize_to_tray") => Some(CloseAction::MinimizeToTray),
        Some("close") => Some(CloseAction::Close),
        Some("exit_directly") => Some(CloseAction::ExitDirectly),
        _ => None,
    };
    let autostart_enabled = config
        .get("autostartEnabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let run_as_admin = config
        .get("runAsAdmin")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let firewall = config.get("firewall");
    let firewall_enabled = firewall
        .and_then(|value| value.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let firewall_allow_lan = firewall
        .and_then(|value| value.get("allowLan"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rules = root.get("rules");
    let rule_doc = |key: &str| -> Result<Option<String>, String> {
        match rules.and_then(|value| value.get(key)) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => {
                if value.get("Format").and_then(Value::as_str) != Some("WinAppGuard.Rules") {
                    return Err(format!("rules.{key} 不是有效的规则导出文档。"));
                }
                serde_json::to_string(value)
                    .map(Some)
                    .map_err(|err| format!("序列化 rules.{key} 失败: {err}"))
            }
        }
    };
    Ok(ImportedConfig {
        language,
        theme_mode,
        ip_geolocation_enabled,
        close_action,
        autostart_enabled,
        run_as_admin,
        firewall_enabled,
        firewall_allow_lan,
        rules_allow_json: rule_doc("allow")?,
        rules_block_json: rule_doc("block")?,
    })
}

fn export_rules_value(raw: Option<&str>) -> serde_json::Value {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        Some(text) => serde_json::from_str::<serde_json::Value>(text)
            .unwrap_or_else(|_| serde_json::Value::String(text.to_string())),
        None => serde_json::Value::Null,
    }
}

pub(crate) fn build_config_export_json(
    snapshot: &ConfigExportSnapshot<'_>,
) -> Result<String, String> {
    let value = json!({
        "format": "WinAppGuard.Export",
        "version": 1,
        "exportedUtc": snapshot.exported_utc,
        "appVersion": snapshot.app_version,
        "rules": {
            "allow": export_rules_value(snapshot.rules_allow_json),
            "block": export_rules_value(snapshot.rules_block_json),
        },
        "config": {
            "language": snapshot.language,
            "themeMode": snapshot.theme_mode,
            "ipGeolocationEnabled": snapshot.ip_geolocation_enabled,
            "closeAction": snapshot.close_action,
            "autostartEnabled": snapshot.autostart_enabled,
            "runAsAdmin": snapshot.run_as_admin_enabled,
            "firewall": {
                "enabled": snapshot.firewall_enabled,
                "allowLan": snapshot.firewall_allow_lan,
            },
        },
        "warnings": snapshot.warnings,
    });
    serde_json::to_string_pretty(&value).map_err(|err| err.to_string())
}
