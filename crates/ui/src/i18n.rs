#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    Zh,
    En,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Text {
    NavConnections,
    NavTraffic,
    NavHealth,
    NavProfiles,
    NavProtection,
    NavBlocklist,
    NavStrictWhitelist,
    NavLogs,
    NavDns,
    NavIds,
    NavNetworkDetection,
    NavIncidents,
    NavSettings,
    StatusOnline,
    StatusOffline,
    StatusConnecting,
    Refresh,
    AutoRefresh,
    Modules,
    Failed,
    Uptime,
    Search,
    SearchHint,
    ColumnProcess,
    ColumnPid,
    ColumnLocal,
    ColumnRemote,
    ColumnState,
    ColumnPath,
    ConnectionsEmpty,
    ConnectionsNoMatch,
    LastScan,
    ConnectionsCount,
    Language,
    Theme,
    ThemeAuto,
    ThemeDark,
    ThemeLight,
    DataPaths,
    ServiceDataDir,
    LocalDataDir,
    SettingsFile,
    About,
    AboutBody,
    UnknownProcess,
    Protocol,
}

impl Lang {
    pub const ALL: [Lang; 2] = [Lang::Zh, Lang::En];

    pub const fn code(self) -> &'static str {
        match self {
            Self::Zh => "zh",
            Self::En => "en",
        }
    }

    pub fn from_code(code: &str) -> Self {
        if code.eq_ignore_ascii_case("en") {
            Self::En
        } else {
            Self::Zh
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Zh => "简体中文",
            Self::En => "English",
        }
    }

    pub const fn pick(self, zh: &'static str, en: &'static str) -> &'static str {
        match self {
            Self::Zh => zh,
            Self::En => en,
        }
    }

    pub const fn text(self, key: Text) -> &'static str {
        match (self, key) {
            (Self::Zh, Text::NavConnections) => "网络连接",
            (Self::En, Text::NavConnections) => "Connections",
            (Self::Zh, Text::NavTraffic) => "流量统计",
            (Self::En, Text::NavTraffic) => "Traffic",
            (Self::Zh, Text::NavHealth) => "健康度",
            (Self::En, Text::NavHealth) => "Health",
            (Self::Zh, Text::NavProfiles) => "程序画像",
            (Self::En, Text::NavProfiles) => "Program Profiles",
            (Self::Zh, Text::NavProtection) => "防护",
            (Self::En, Text::NavProtection) => "Protection",
            (Self::Zh, Text::NavBlocklist) => "黑名单",
            (Self::En, Text::NavBlocklist) => "Blocklist",
            (Self::Zh, Text::NavStrictWhitelist) => "严格白名单",
            (Self::En, Text::NavStrictWhitelist) => "Strict Whitelist",
            (Self::Zh, Text::NavLogs) => "记录",
            (Self::En, Text::NavLogs) => "Logs",
            (Self::Zh, Text::NavDns) => "DNS",
            (Self::En, Text::NavDns) => "DNS",
            (Self::Zh, Text::NavIds) => "IDS",
            (Self::En, Text::NavIds) => "IDS",
            (Self::Zh, Text::NavNetworkDetection) => "网络检测",
            (Self::En, Text::NavNetworkDetection) => "Network Detection",
            (Self::Zh, Text::NavIncidents) => "事件链",
            (Self::En, Text::NavIncidents) => "Incidents",
            (Self::Zh, Text::NavSettings) => "设置",
            (Self::En, Text::NavSettings) => "Settings",
            (Self::Zh, Text::StatusOnline) => "服务在线",
            (Self::En, Text::StatusOnline) => "Service Online",
            (Self::Zh, Text::StatusOffline) => "服务离线",
            (Self::En, Text::StatusOffline) => "Service Offline",
            (Self::Zh, Text::StatusConnecting) => "正在连接服务",
            (Self::En, Text::StatusConnecting) => "Connecting",
            (Self::Zh, Text::Refresh) => "刷新",
            (Self::En, Text::Refresh) => "Refresh",
            (Self::Zh, Text::AutoRefresh) => "自动刷新",
            (Self::En, Text::AutoRefresh) => "Auto Refresh",
            (Self::Zh, Text::Modules) => "模块",
            (Self::En, Text::Modules) => "Modules",
            (Self::Zh, Text::Failed) => "失败",
            (Self::En, Text::Failed) => "failed",
            (Self::Zh, Text::Uptime) => "运行时间",
            (Self::En, Text::Uptime) => "Uptime",
            (Self::Zh, Text::Search) => "搜索",
            (Self::En, Text::Search) => "Search",
            (Self::Zh, Text::SearchHint) => "按进程、PID、地址或状态过滤",
            (Self::En, Text::SearchHint) => "Filter by process, PID, address or state",
            (Self::Zh, Text::ColumnProcess) => "进程",
            (Self::En, Text::ColumnProcess) => "Process",
            (Self::Zh, Text::ColumnPid) => "PID",
            (Self::En, Text::ColumnPid) => "PID",
            (Self::Zh, Text::ColumnLocal) => "本地地址",
            (Self::En, Text::ColumnLocal) => "Local",
            (Self::Zh, Text::ColumnRemote) => "远端地址",
            (Self::En, Text::ColumnRemote) => "Remote",
            (Self::Zh, Text::ColumnState) => "状态",
            (Self::En, Text::ColumnState) => "State",
            (Self::Zh, Text::ColumnPath) => "映像路径",
            (Self::En, Text::ColumnPath) => "Image Path",
            (Self::Zh, Text::ConnectionsEmpty) => "暂无连接数据。",
            (Self::En, Text::ConnectionsEmpty) => "No connection data yet.",
            (Self::Zh, Text::ConnectionsNoMatch) => "没有匹配当前过滤条件的连接。",
            (Self::En, Text::ConnectionsNoMatch) => "No connections match the current filter.",
            (Self::Zh, Text::LastScan) => "上次扫描",
            (Self::En, Text::LastScan) => "Last scan",
            (Self::Zh, Text::ConnectionsCount) => "连接数",
            (Self::En, Text::ConnectionsCount) => "Connections",
            (Self::Zh, Text::Language) => "语言",
            (Self::En, Text::Language) => "Language",
            (Self::Zh, Text::Theme) => "主题",
            (Self::En, Text::Theme) => "Theme",
            (Self::Zh, Text::ThemeAuto) => "跟随系统",
            (Self::En, Text::ThemeAuto) => "Follow system",
            (Self::Zh, Text::ThemeDark) => "深色（黑色）",
            (Self::En, Text::ThemeDark) => "Dark (black)",
            (Self::Zh, Text::ThemeLight) => "浅色（白色）",
            (Self::En, Text::ThemeLight) => "Light (white)",
            (Self::Zh, Text::DataPaths) => "数据目录",
            (Self::En, Text::DataPaths) => "Data Directories",
            (Self::Zh, Text::ServiceDataDir) => "服务数据目录",
            (Self::En, Text::ServiceDataDir) => "Service data directory",
            (Self::Zh, Text::LocalDataDir) => "界面数据目录",
            (Self::En, Text::LocalDataDir) => "UI data directory",
            (Self::Zh, Text::SettingsFile) => "界面设置文件",
            (Self::En, Text::SettingsFile) => "UI settings file",
            (Self::Zh, Text::About) => "关于",
            (Self::En, Text::About) => "About",
            (Self::Zh, Text::AboutBody) => {
                "P1 核心防火墙闭环：连接扫描与筛选汇总、规则管理、分组、限时到期、导入导出、严格模式与临时锁网；P2 记录审计与 DNS 采集、本机配置完整性对比；P3 流量统计：按程序累计上传/下载、实时速率与 5 分钟曲线（基于 Npcap 解析 TCP/UDP 头，不含载荷，累计值跨服务重启保留）；P4 新程序联网提醒：首次联网程序基线与新程序提醒、自动阻止通道；P5 反扫描：端口扫描检测、事件与临时封禁；P6 局域网安全：ARP/DHCP 设备发现、IPv6、DNS 与名称解析安全事件；P7 IDS 与网络检测：异常流量告警、IOC 匹配、Suricata 规则检测与临时封禁；P8 事件链：脚本投递、LOLBin C2 与阻断规避关联分析与裁决；P9 受保护模式：所有者密钥签名与提权通道。"
            }
            (Self::En, Text::AboutBody) => {
                "P1 core firewall loop: connection scan with filters and summary, rule management, groups, expiry, import/export, strict mode and timed lockdown; P2 audit and DNS logging plus local config integrity; P3 traffic stats: per-program upload/download totals, live rates and a 5-minute chart (Npcap TCP/UDP header parsing without payload; totals persist across service restarts); P4 new program alerts: baseline and first-seen network alerts with an auto-block path; P5 anti-scan: port scan detection, events and temporary blocks; P6 LAN security: ARP/DHCP device discovery plus IPv6, DNS and name resolution security events; P7 IDS and network detection: anomaly alerts, IOC matching, Suricata rule detection and temporary blocks; P8 incidents: script delivery, LOLBin C2 and block evasion correlation with verdicts; P9 protected mode: owner-key request signing and elevated command path."
            }
            (Self::Zh, Text::UnknownProcess) => "(未知进程)",
            (Self::En, Text::UnknownProcess) => "(unknown process)",
            (Self::Zh, Text::Protocol) => "协议版本",
            (Self::En, Text::Protocol) => "Protocol",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_codes_round_trip() {
        assert_eq!(Lang::from_code("zh"), Lang::Zh);
        assert_eq!(Lang::from_code("EN"), Lang::En);
        assert_eq!(Lang::from_code("fr"), Lang::Zh);
        assert_eq!(Lang::Zh.code(), "zh");
        assert_eq!(Lang::En.code(), "en");
    }

    #[test]
    fn translations_are_non_empty() {
        for lang in Lang::ALL {
            assert!(!lang.text(Text::NavConnections).is_empty());
            assert!(!lang.text(Text::NavSettings).is_empty());
            assert!(!lang.text(Text::NavNetworkDetection).is_empty());
            assert!(!lang.text(Text::ThemeAuto).is_empty());
        }
    }

    #[test]
    fn every_text_key_has_translation_in_both_languages() {
        use Text::*;
        let all = [
            NavConnections,
            NavTraffic,
            NavProtection,
            NavBlocklist,
            NavStrictWhitelist,
            NavLogs,
            NavDns,
            NavIds,
            NavNetworkDetection,
            NavIncidents,
            NavSettings,
            StatusOnline,
            StatusOffline,
            StatusConnecting,
            Refresh,
            AutoRefresh,
            Modules,
            Failed,
            Uptime,
            Search,
            SearchHint,
            ColumnProcess,
            ColumnPid,
            ColumnLocal,
            ColumnRemote,
            ColumnState,
            ColumnPath,
            ConnectionsEmpty,
            ConnectionsNoMatch,
            LastScan,
            ConnectionsCount,
            Language,
            Theme,
            ThemeAuto,
            ThemeDark,
            ThemeLight,
            DataPaths,
            ServiceDataDir,
            LocalDataDir,
            SettingsFile,
            About,
            AboutBody,
            UnknownProcess,
            Protocol,
        ];
        for lang in Lang::ALL {
            assert!(!lang.display_name().is_empty());
            for key in all {
                assert!(
                    !lang.text(key).trim().is_empty(),
                    "{lang:?} 缺少翻译: {key:?}"
                );
            }
        }
    }
}
