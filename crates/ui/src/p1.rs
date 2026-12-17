use contracts::RuleDto;
use corelib::{is_unspecified_or_loopback, TcpConnection, TcpState};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Process,
    Pid,
    Local,
    Remote,
    State,
    Sign,
    Path,
}

/// 汇总表可排序列（独立于原始连接表的列集合）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummarySortColumn {
    Process,
    Pid,
    Connections,
    Remote,
    State,
    Rule,
    Sign,
    Path,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionFilter {
    pub search: String,
    pub hide_loopback: bool,
    pub hide_listening: bool,
    pub hide_closed: bool,
    pub sort: Option<SortColumn>,
    pub ascending: bool,
}

pub fn is_closed_like(state: TcpState) -> bool {
    matches!(
        state,
        TcpState::Closed
            | TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::TimeWait
            | TcpState::LastAck
            | TcpState::DeleteTcb
    )
}

pub fn connection_matches(conn: &TcpConnection, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let pid = conn.pid.to_string();
    conn.process
        .process_name
        .to_ascii_lowercase()
        .contains(&query)
        || conn.process.path.to_ascii_lowercase().contains(&query)
        || pid.contains(&query)
        || conn.local.to_string().contains(&query)
        || conn.remote.to_string().contains(&query)
        || conn.state.as_str().to_ascii_lowercase().contains(&query)
}

pub fn filtered_connections<'a>(
    connections: &'a [TcpConnection],
    filter: &ConnectionFilter,
) -> Vec<&'a TcpConnection> {
    let mut out: Vec<&TcpConnection> = connections
        .iter()
        .filter(|conn| {
            if filter.hide_loopback
                && (is_unspecified_or_loopback(conn.local.ip())
                    || is_unspecified_or_loopback(conn.remote.ip()))
            {
                return false;
            }
            if filter.hide_listening && conn.state == TcpState::Listen {
                return false;
            }
            if filter.hide_closed && is_closed_like(conn.state) {
                return false;
            }
            connection_matches(conn, &filter.search)
        })
        .collect();

    if let Some(column) = filter.sort {
        out.sort_by(|a, b| {
            let ord = match column {
                SortColumn::Process => a
                    .process
                    .process_name
                    .to_ascii_lowercase()
                    .cmp(&b.process.process_name.to_ascii_lowercase()),
                SortColumn::Pid => a.pid.cmp(&b.pid),
                SortColumn::Local => a.local.cmp(&b.local),
                SortColumn::Remote => a.remote.cmp(&b.remote),
                SortColumn::State => a.state.as_str().cmp(b.state.as_str()),
                SortColumn::Sign => a
                    .process
                    .path
                    .to_ascii_lowercase()
                    .cmp(&b.process.path.to_ascii_lowercase()),
                SortColumn::Path => a
                    .process
                    .path
                    .to_ascii_lowercase()
                    .cmp(&b.process.path.to_ascii_lowercase()),
            };
            let ord = if filter.ascending { ord } else { ord.reverse() };
            if ord == Ordering::Equal {
                a.pid
                    .cmp(&b.pid)
                    .then(a.local.cmp(&b.local))
                    .then(a.remote.cmp(&b.remote))
            } else {
                ord
            }
        });
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramSummary {
    pub key: String,
    pub process_name: String,
    pub path: String,
    pub pids: Vec<u32>,
    pub connection_count: usize,
    pub remote_endpoints: Vec<String>,
    pub established_count: usize,
    pub listening_count: usize,
}

impl ProgramSummary {
    pub fn pid_text(&self) -> String {
        match self.pids.as_slice() {
            [] => "—".to_string(),
            [single] => single.to_string(),
            many => format!("多进程（{}）", many.len()),
        }
    }

    pub fn state_text(&self) -> String {
        let mut parts = Vec::new();
        if self.established_count > 0 {
            parts.push(format!("已建立 {}", self.established_count));
        }
        if self.listening_count > 0 {
            parts.push(format!("监听 {}", self.listening_count));
        }
        let other = self
            .connection_count
            .saturating_sub(self.established_count + self.listening_count);
        if other > 0 {
            parts.push(format!("其它 {other}"));
        }
        if parts.is_empty() {
            "—".to_string()
        } else {
            parts.join(" / ")
        }
    }
}

pub fn summarize_connections(connections: &[&TcpConnection]) -> Vec<ProgramSummary> {
    let mut groups: BTreeMap<String, ProgramSummary> = BTreeMap::new();
    let mut pid_sets: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    let mut endpoints: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for conn in connections {
        let path = conn.process.path.trim();
        let key = if path.is_empty() {
            format!("pid:{}", conn.pid)
        } else {
            path.strip_prefix(r"\\?\")
                .unwrap_or(path)
                .to_ascii_lowercase()
        };
        let summary = groups.entry(key.clone()).or_insert_with(|| ProgramSummary {
            key: key.clone(),
            process_name: if conn.process.process_name.is_empty() {
                format!("PID {}", conn.pid)
            } else {
                conn.process.process_name.clone()
            },
            path: path.to_string(),
            pids: Vec::new(),
            connection_count: 0,
            remote_endpoints: Vec::new(),
            established_count: 0,
            listening_count: 0,
        });
        summary.connection_count += 1;
        if conn.state == TcpState::Established {
            summary.established_count += 1;
        } else if conn.state == TcpState::Listen {
            summary.listening_count += 1;
        }
        pid_sets.entry(key.clone()).or_default().insert(conn.pid);
        if conn.remote.port() != 0 && !is_unspecified_or_loopback(conn.remote.ip()) {
            endpoints
                .entry(key)
                .or_default()
                .insert(conn.remote.to_string());
        }
    }

    let mut out: Vec<ProgramSummary> = groups
        .into_iter()
        .map(|(key, mut summary)| {
            summary.pids = pid_sets
                .remove(&key)
                .map(|set| set.into_iter().collect())
                .unwrap_or_default();
            summary.remote_endpoints = endpoints
                .remove(&key)
                .map(|set| set.into_iter().collect())
                .unwrap_or_default();
            summary
        })
        .collect();
    out.sort_by(|a, b| {
        a.process_name
            .to_ascii_lowercase()
            .cmp(&b.process_name.to_ascii_lowercase())
            .then(a.key.cmp(&b.key))
    });
    out
}

/// 对按程序汇总结果排序；Rule/Sign 列由调用方传入稳定 key（如本地化标签文本）。
pub fn sort_summaries<F, G>(
    summaries: &mut [ProgramSummary],
    column: Option<SummarySortColumn>,
    ascending: bool,
    rule_key: F,
    sign_key: G,
) where
    F: Fn(&ProgramSummary) -> String,
    G: Fn(&ProgramSummary) -> String,
{
    let Some(column) = column else {
        return;
    };
    summaries.sort_by(|a, b| {
        let ord = match column {
            SummarySortColumn::Process => a
                .process_name
                .to_ascii_lowercase()
                .cmp(&b.process_name.to_ascii_lowercase()),
            SummarySortColumn::Pid => a.pids.cmp(&b.pids),
            SummarySortColumn::Connections => a.connection_count.cmp(&b.connection_count),
            SummarySortColumn::Remote => a
                .remote_endpoints
                .join(", ")
                .to_ascii_lowercase()
                .cmp(&b.remote_endpoints.join(", ").to_ascii_lowercase()),
            SummarySortColumn::State => a
                .state_text()
                .to_ascii_lowercase()
                .cmp(&b.state_text().to_ascii_lowercase()),
            SummarySortColumn::Rule => rule_key(a)
                .to_ascii_lowercase()
                .cmp(&rule_key(b).to_ascii_lowercase()),
            SummarySortColumn::Sign => sign_key(a)
                .to_ascii_lowercase()
                .cmp(&sign_key(b).to_ascii_lowercase()),
            SummarySortColumn::Path => a
                .path
                .to_ascii_lowercase()
                .cmp(&b.path.to_ascii_lowercase()),
        };
        let ord = if ascending { ord } else { ord.reverse() };
        if ord == Ordering::Equal {
            a.process_name
                .to_ascii_lowercase()
                .cmp(&b.process_name.to_ascii_lowercase())
                .then(a.key.cmp(&b.key))
        } else {
            ord
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleState {
    Blocked,
    Allowed,
    None,
}

fn normalize_path(value: &str) -> String {
    value
        .trim()
        .strip_prefix(r"\\?\")
        .unwrap_or(value.trim())
        .to_ascii_lowercase()
}

pub fn rule_state_for(path: &str, rules: &[RuleDto]) -> RuleState {
    let normalized = normalize_path(path);
    if normalized.is_empty() {
        return RuleState::None;
    }
    let mut allowed = false;
    for rule in rules {
        if !rule.enabled || rule.kind != "program" {
            continue;
        }
        if normalize_path(&rule.value) != normalized {
            continue;
        }
        if rule.action == "block" {
            return RuleState::Blocked;
        }
        if rule.action == "allow" {
            allowed = true;
        }
    }
    if allowed {
        RuleState::Allowed
    } else {
        RuleState::None
    }
}

pub fn expiry_display(token: &str) -> String {
    let token = token.trim();
    if token.is_empty() {
        return "永久".to_string();
    }
    if let Some(rest) = token.strip_prefix("自动解除=重启@") {
        return format!("重启后解除（{rest}）");
    }
    if let Some(rest) = token.strip_prefix("自动解除=") {
        return format!("限时解除（{rest}）");
    }
    token.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use corelib::ProcessIdentity;
    use std::net::SocketAddr;

    fn conn(
        pid: u32,
        name: &str,
        path: &str,
        local: &str,
        remote: &str,
        state: TcpState,
    ) -> TcpConnection {
        TcpConnection {
            ipv6: local.contains('['),
            local: local.parse::<SocketAddr>().unwrap(),
            remote: remote.parse::<SocketAddr>().unwrap(),
            state,
            pid,
            process: ProcessIdentity {
                pid,
                path: path.to_string(),
                process_name: name.to_string(),
            },
        }
    }

    fn sample() -> Vec<TcpConnection> {
        vec![
            conn(
                10,
                "Browser.exe",
                r"C:\Apps\Browser.exe",
                "192.168.1.2:50000",
                "93.184.216.34:443",
                TcpState::Established,
            ),
            conn(
                10,
                "Browser.exe",
                r"C:\Apps\Browser.exe",
                "192.168.1.2:50001",
                "93.184.216.34:443",
                TcpState::Established,
            ),
            conn(
                20,
                "Local.exe",
                r"C:\Apps\Local.exe",
                "127.0.0.1:8080",
                "127.0.0.1:9000",
                TcpState::Established,
            ),
            conn(30, "", "", "0.0.0.0:135", "0.0.0.0:0", TcpState::Listen),
            conn(
                40,
                "Old.exe",
                r"C:\Apps\Old.exe",
                "192.168.1.2:50002",
                "1.1.1.1:80",
                TcpState::TimeWait,
            ),
        ]
    }

    #[test]
    fn filters_hide_loopback_listen_and_closed() {
        let connections = sample();
        let default_filter = ConnectionFilter {
            search: String::new(),
            hide_loopback: true,
            hide_listening: true,
            hide_closed: true,
            sort: None,
            ascending: true,
        };
        let visible = filtered_connections(&connections, &default_filter);
        assert_eq!(visible.len(), 2);
        assert!(visible.iter().all(|c| c.pid == 10));

        let all = filtered_connections(
            &connections,
            &ConnectionFilter {
                hide_loopback: false,
                hide_listening: false,
                hide_closed: false,
                ..Default::default()
            },
        );
        assert_eq!(all.len(), 5);

        let search = filtered_connections(
            &connections,
            &ConnectionFilter {
                search: "browser".to_string(),
                ..Default::default()
            },
        );
        assert_eq!(search.len(), 2);
        assert_eq!(search[0].pid, 10);
    }

    #[test]
    fn sorting_is_deterministic_for_each_column() {
        let connections = sample();
        let filter = ConnectionFilter {
            hide_loopback: false,
            hide_listening: false,
            hide_closed: false,
            sort: Some(SortColumn::Pid),
            ascending: true,
            ..Default::default()
        };
        let pids: Vec<u32> = filtered_connections(&connections, &filter)
            .iter()
            .map(|c| c.pid)
            .collect();
        assert_eq!(pids, vec![10, 10, 20, 30, 40]);

        let desc = ConnectionFilter {
            ascending: false,
            ..filter.clone()
        };
        let pids: Vec<u32> = filtered_connections(&connections, &desc)
            .iter()
            .map(|c| c.pid)
            .collect();
        assert_eq!(pids, vec![40, 30, 20, 10, 10]);

        let by_process = ConnectionFilter {
            sort: Some(SortColumn::Process),
            ..filter.clone()
        };
        let names: Vec<&str> = filtered_connections(&connections, &by_process)
            .iter()
            .map(|c| c.process.process_name.as_str())
            .collect();
        assert_eq!(names[0], "");
        assert_eq!(names[1], "Browser.exe");
        assert_eq!(names.last().copied(), Some("Old.exe"));

        for col in [
            SortColumn::Local,
            SortColumn::Remote,
            SortColumn::State,
            SortColumn::Path,
        ] {
            let filtered = filtered_connections(
                &connections,
                &ConnectionFilter {
                    sort: Some(col),
                    ascending: true,
                    ..filter.clone()
                },
            );
            assert_eq!(filtered.len(), 5);
        }
    }

    #[test]
    fn summarize_groups_by_path_and_falls_back_to_pid() {
        let connections = sample();
        let refs: Vec<&TcpConnection> = connections.iter().collect();
        let summary = summarize_connections(&refs);
        assert_eq!(summary.len(), 4);
        let browser = summary
            .iter()
            .find(|s| s.process_name == "Browser.exe")
            .unwrap();
        assert_eq!(browser.connection_count, 2);
        assert_eq!(browser.established_count, 2);
        assert_eq!(browser.pids, vec![10]);
        assert_eq!(browser.remote_endpoints, vec!["93.184.216.34:443"]);
        assert_eq!(browser.pid_text(), "10");
        assert!(browser.state_text().contains("已建立 2"));

        let listen = summary
            .iter()
            .find(|s| s.process_name.is_empty() || s.path.is_empty())
            .unwrap();
        assert_eq!(listen.key, "pid:30");
        assert_eq!(listen.listening_count, 1);
        assert_eq!(listen.remote_endpoints.len(), 0);
    }

    #[test]
    fn rule_state_prefers_block_and_normalizes_path_case() {
        let rules = vec![
            RuleDto {
                name: "b".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\Browser.exe".to_string(),
                action: "block".to_string(),
                expiry: String::new(),
                scope: String::new(),
                group: String::new(),
                enabled: true,
                remote_ip: None,
            },
            RuleDto {
                name: "a".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\Browser.exe".to_string(),
                action: "allow".to_string(),
                expiry: String::new(),
                scope: String::new(),
                group: String::new(),
                enabled: true,
                remote_ip: None,
            },
            RuleDto {
                name: "o".to_string(),
                kind: "program".to_string(),
                value: r"C:\Apps\Other.exe".to_string(),
                action: "allow".to_string(),
                expiry: String::new(),
                scope: String::new(),
                group: String::new(),
                enabled: true,
                remote_ip: None,
            },
            RuleDto {
                name: "ip".to_string(),
                kind: "ip".to_string(),
                value: "1.2.3.4".to_string(),
                action: "block".to_string(),
                expiry: String::new(),
                scope: String::new(),
                group: String::new(),
                enabled: true,
                remote_ip: None,
            },
        ];
        assert_eq!(
            rule_state_for(r"\\?\c:\apps\browser.EXE", &rules),
            RuleState::Blocked
        );
        assert_eq!(
            rule_state_for(r"C:\Apps\Other.exe", &rules),
            RuleState::Allowed
        );
        assert_eq!(
            rule_state_for(r"C:\Apps\Missing.exe", &rules),
            RuleState::None
        );
        assert_eq!(rule_state_for("", &rules), RuleState::None);
    }

    #[test]
    fn expiry_display_formats_tokens() {
        assert_eq!(expiry_display(""), "永久");
        assert_eq!(
            expiry_display("自动解除=2026-12-17T00:00:00Z"),
            "限时解除（2026-12-17T00:00:00Z）"
        );
        assert_eq!(
            expiry_display("自动解除=重启@2026-12-17T00:00:00Z"),
            "重启后解除（2026-12-17T00:00:00Z）"
        );
    }

    #[test]
    fn summary_sorting_is_deterministic_for_each_column() {
        let connections = sample();
        let refs: Vec<&TcpConnection> = connections.iter().collect();
        let base = summarize_connections(&refs);

        let sorted = |col: SummarySortColumn, asc: bool| -> Vec<ProgramSummary> {
            let mut items = base.clone();
            sort_summaries(
                &mut items,
                Some(col),
                asc,
                |s| format!("rule:{}", s.path),
                |s| format!("sign:{}", s.path),
            );
            items
        };

        let by_count = sorted(SummarySortColumn::Connections, false);
        assert_eq!(by_count[0].connection_count, 2);

        let by_pid = sorted(SummarySortColumn::Pid, true);
        let pids: Vec<Vec<u32>> = by_pid.iter().map(|s| s.pids.clone()).collect();
        let mut expected = pids.clone();
        expected.sort();
        assert_eq!(pids, expected);

        for col in [
            SummarySortColumn::Process,
            SummarySortColumn::Connections,
            SummarySortColumn::Remote,
            SummarySortColumn::State,
            SummarySortColumn::Rule,
            SummarySortColumn::Sign,
            SummarySortColumn::Path,
        ] {
            let asc = sorted(col, true);
            let desc = sorted(col, false);
            assert_eq!(asc.len(), base.len());
            assert_eq!(desc.len(), base.len());
        }

        let mut unsorted = base.clone();
        sort_summaries(
            &mut unsorted,
            None,
            false,
            |_| String::new(),
            |_| String::new(),
        );
        let unsorted_keys: Vec<&str> = unsorted.iter().map(|s| s.key.as_str()).collect();
        let base_keys: Vec<&str> = base.iter().map(|s| s.key.as_str()).collect();
        assert_eq!(unsorted_keys, base_keys);
    }
}
