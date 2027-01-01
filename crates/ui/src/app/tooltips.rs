use super::*;

/// 专业术语/指标提示文案键，集中管理便于纯函数测试与中英文同步。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Tip {
    Npcap,
    ConfigSnapshot,
    AntiScanStatus,
    AntiScanSensitivity,
    AntiScanUdp,
    AntiScanIcmp,
    AntiScanAllowList,
    DnsCollection,
    DnsCollectingStat,
    LanCollecting,
    LanAutoBlockDhcp,
    LanSecurityStatus,
    DnsMonitor,
    DnsMonitorSwitch,
    DnsMonitorCollecting,
    DnsMonitorMaxRecords,
    DnsBypass,
    DnsTtl,
    IdsCollecting,
    IdsSensitivity,
    IdsRetention,
    IdsFlowCount,
    IdsEventsLost,
    IdsAlerts,
    IdsSuppressions,
    IdsIocLoaded,
    IdsIocMatches,
    IdsIocSource,
    IdsIocDataset,
    IdsRules,
    IdsBeaconing,
    IdsScan,
    IdsLateral,
    IdsDnsRule,
    IdsIocRule,
    IdsIocMinConfidence,
    NetworkStatus,
    NetworkEngine,
    NetworkSuricataVersion,
    NetworkRuleCount,
    NetworkEvents,
    NetworkAlerts,
    NetworkActiveBlocks,
    NetworkCaptureDevice,
    NetworkEve,
    NetworkProfile,
    NetworkRetention,
    NetworkAdapter,
    NetworkCategories,
    NetworkConfidence,
    IncidentStatus,
    IncidentEnabled,
    IncidentActive,
    IncidentProcesses,
    IncidentPending,
    IncidentStoryFires,
    IncidentBus,
    IncidentCandidates,
    IncidentPendingDropped,
    IncidentStory,
    IncidentStoryScript,
    IncidentStoryLolbin,
    IncidentStoryEvasion,
    IncidentVerdict,
}

#[cfg(test)]
pub(crate) const ALL_TIPS: &[Tip] = &[
    Tip::Npcap,
    Tip::ConfigSnapshot,
    Tip::AntiScanStatus,
    Tip::AntiScanSensitivity,
    Tip::AntiScanUdp,
    Tip::AntiScanIcmp,
    Tip::AntiScanAllowList,
    Tip::DnsCollection,
    Tip::DnsCollectingStat,
    Tip::LanCollecting,
    Tip::LanAutoBlockDhcp,
    Tip::LanSecurityStatus,
    Tip::DnsMonitor,
    Tip::DnsMonitorSwitch,
    Tip::DnsMonitorCollecting,
    Tip::DnsMonitorMaxRecords,
    Tip::DnsBypass,
    Tip::DnsTtl,
    Tip::IdsCollecting,
    Tip::IdsSensitivity,
    Tip::IdsRetention,
    Tip::IdsFlowCount,
    Tip::IdsEventsLost,
    Tip::IdsAlerts,
    Tip::IdsSuppressions,
    Tip::IdsIocLoaded,
    Tip::IdsIocMatches,
    Tip::IdsIocSource,
    Tip::IdsIocDataset,
    Tip::IdsRules,
    Tip::IdsBeaconing,
    Tip::IdsScan,
    Tip::IdsLateral,
    Tip::IdsDnsRule,
    Tip::IdsIocRule,
    Tip::IdsIocMinConfidence,
    Tip::NetworkStatus,
    Tip::NetworkEngine,
    Tip::NetworkSuricataVersion,
    Tip::NetworkRuleCount,
    Tip::NetworkEvents,
    Tip::NetworkAlerts,
    Tip::NetworkActiveBlocks,
    Tip::NetworkCaptureDevice,
    Tip::NetworkEve,
    Tip::NetworkProfile,
    Tip::NetworkRetention,
    Tip::NetworkAdapter,
    Tip::NetworkCategories,
    Tip::NetworkConfidence,
    Tip::IncidentStatus,
    Tip::IncidentEnabled,
    Tip::IncidentActive,
    Tip::IncidentProcesses,
    Tip::IncidentPending,
    Tip::IncidentStoryFires,
    Tip::IncidentBus,
    Tip::IncidentCandidates,
    Tip::IncidentPendingDropped,
    Tip::IncidentStory,
    Tip::IncidentStoryScript,
    Tip::IncidentStoryLolbin,
    Tip::IncidentStoryEvasion,
    Tip::IncidentVerdict,
];

pub(crate) fn tip_text(tip: Tip, lang: Lang) -> &'static str {
    match tip {
        Tip::Npcap => lang.pick(
            "Npcap 是 Windows 抓包驱动库，流量统计、反扫描、局域网与网络检测依赖它读取报文头。",
            "Npcap is a Windows packet capture library used by traffic, anti-scan, LAN and network detection to read packet headers.",
        ),
        Tip::ConfigSnapshot => lang.pick(
            "首次采集的本机配置基线，用于对比后续 hosts、代理与 DNS 配置变化。",
            "Baseline captured on first run for comparing later hosts, proxy and DNS changes.",
        ),
        Tip::AntiScanStatus => lang.pick(
            "反扫描功能是否已启用，以及当前是否正在抓包采集。",
            "Whether anti-scan is enabled and currently capturing packets.",
        ),
        Tip::AntiScanSensitivity => lang.pick(
            "判定为扫描所需的探测数量阈值。标准：同一来源 60 秒内约 20 个端口即告警，较灵敏；保守：阈值约为标准的两倍，更难触发、误报更少，慢速扫描可能漏判。",
            "Probe-count threshold that decides when traffic counts as scanning. Standard: about 20 ports from one source within 60s raises an alert; Conservative: roughly double the threshold, harder to trigger with fewer false positives.",
        ),
        Tip::AntiScanUdp => lang.pick(
            "检测 UDP 端口探测，仅统计本机有活动监听端口的 UDP 探测。",
            "Detects UDP port probes targeting active local listening ports only.",
        ),
        Tip::AntiScanIcmp => lang.pick(
            "检测 ICMP Echo 请求，用于识别 ping 扫描。",
            "Detects ICMP Echo requests used for ping scanning.",
        ),
        Tip::AntiScanAllowList => lang.pick(
            "这些来源 IP 不参与反扫描检测与自动封禁。点击打开弹窗可逐条添加或移除，也可在扫描事件行右键加入。",
            "Source IPs exempt from anti-scan detection and auto-blocking. Open the dialog to add or remove entries, or right-click a scan event.",
        ),
        Tip::DnsCollection => lang.pick(
            "通过 Windows DNS ETW 记录各进程发起的域名查询。",
            "Records domain queries issued by processes via Windows DNS ETW.",
        ),
        Tip::DnsCollectingStat => lang.pick(
            "当前是否正在采集 DNS 查询事件。",
            "Whether DNS query events are currently being collected.",
        ),
        Tip::LanCollecting => lang.pick(
            "当前是否正在抓取局域网帧进行设备与安全分析。",
            "Whether LAN frames are currently captured for device and security analysis.",
        ),
        Tip::LanAutoBlockDhcp => lang.pick(
            "检测到非网关 DHCP 服务器时自动临时封禁其来源。",
            "Automatically blocks a rogue DHCP server temporarily when detected.",
        ),
        Tip::LanSecurityStatus => lang.pick(
            "局域网安全检测总开关状态，控制 ARP/DHCP/IPv6/DNS/名称解析抓包；与独立 DNS 监控开关相互独立。",
            "Master LAN security monitoring switch controlling ARP/DHCP/IPv6/DNS/name-resolution capture; independent from the DNS monitor switch.",
        ),
        Tip::DnsMonitor => lang.pick(
            "使用独立 Npcap 会话解析 UDP/53 DNS 响应，统计绕过与 TTL，不保存原始报文。",
            "Uses a separate Npcap session to parse UDP/53 DNS responses for bypass and TTL stats without storing raw packets.",
        ),
        Tip::DnsMonitorSwitch => lang.pick(
            "独立 DNS 监控开关，默认关闭；与上方的局域网安全总开关相互独立。",
            "Independent DNS monitor switch, off by default; independent from the LAN security master switch above.",
        ),
        Tip::DnsMonitorCollecting => lang.pick(
            "独立 DNS 监控当前是否正在抓包采集；已启用但 Npcap 不可用或启动失败时显示未采集。",
            "Whether the independent DNS monitor is currently capturing; shows not collecting when enabled but Npcap is unavailable or failed to start.",
        ),
        Tip::DnsMonitorMaxRecords => lang.pick(
            "独立 DNS 监控在内存中最多保留的 TTL 域名记录数量，超出时淘汰最久未出现的记录，可设置 16–10000。",
            "Maximum number of TTL domain records kept in memory by the independent DNS monitor; oldest entries are evicted when exceeded. Range 16-10000.",
        ),
        Tip::DnsBypass => lang.pick(
            "绕过系统配置的 DNS 解析次数，用于发现程序自行指定 DNS 服务器。",
            "Count of DNS resolutions bypassing system DNS settings, indicating custom resolvers.",
        ),
        Tip::DnsTtl => lang.pick(
            "已记录域名的 TTL 统计：短 TTL 为不超过 60 秒，可疑为短 TTL 且应答 IP 变化或 TTL 差达到 60 秒。",
            "Recorded domain TTL stats: short is at most 60s; suspicious is short with changed answer IP or a TTL gap of at least 60s.",
        ),
        Tip::IdsCollecting => lang.pick(
            "IDS 是否正在接收连接流与 DNS 查询观察数据。",
            "Whether IDS is receiving flow and DNS observation data.",
        ),
        Tip::IdsSensitivity => lang.pick(
            "敏感度：保守提高触发阈值减少误报，标准更灵敏。",
            "Sensitivity: conservative raises thresholds to reduce false positives; standard is more sensitive.",
        ),
        Tip::IdsRetention => lang.pick(
            "告警保存天数，超过保留期的告警会被自动清理。",
            "Number of days alerts are kept before automatic pruning.",
        ),
        Tip::IdsFlowCount => lang.pick(
            "当前滑动窗口内跟踪的连接流数量。",
            "Number of connection flows tracked in the current sliding window.",
        ),
        Tip::IdsEventsLost => lang.pick(
            "已处理的观察事件数 / 因队列满被丢弃的事件数。",
            "Processed observation events / events dropped because the queue was full.",
        ),
        Tip::IdsAlerts => lang.pick(
            "未读告警数 / 当前保留的告警总数。",
            "Unread alerts / total alerts currently retained.",
        ),
        Tip::IdsSuppressions => lang.pick(
            "当前生效的抑制规则数量。",
            "Number of currently active suppression rules.",
        ),
        Tip::IdsIocLoaded => lang.pick(
            "本地 ThreatFox IOC 情报库是否已加载。",
            "Whether the local ThreatFox IOC library is loaded.",
        ),
        Tip::IdsIocMatches => lang.pick(
            "命中 IOC 的告警数 / 解析 IOC 文件时的坏行数。",
            "Alerts matching IOCs / malformed rows skipped while parsing the IOC file.",
        ),
        Tip::IdsIocSource => lang.pick(
            "IOC CSV 文件头记录的更新时间。",
            "Update time recorded in the IOC CSV header.",
        ),
        Tip::IdsIocDataset => lang.pick(
            "ThreatFox 数据集中可用的 IP / 域名条目数。",
            "Usable IP / domain entries in the ThreatFox dataset.",
        ),
        Tip::IdsRules => lang.pick(
            "选择要启用的行为检测规则：Beaconing、扫描、横向移动、DNS 与 IOC。",
            "Choose which behavioral detection rules to enable: beaconing, scan, lateral movement, DNS and IOC.",
        ),
        Tip::IdsBeaconing => lang.pick(
            "识别周期性外联或心跳行为，常见于 C2 通信。",
            "Detects periodic outbound connections or heartbeats typical of C2 traffic.",
        ),
        Tip::IdsScan => lang.pick(
            "识别短时间访问大量端口或主机的出站扫描行为。",
            "Detects outbound scanning that contacts many ports or hosts in a short time.",
        ),
        Tip::IdsLateral => lang.pick(
            "识别短时间访问多台内网主机管理端口（445/3389/5985 等）的行为。",
            "Detects short-time access to admin ports (445/3389/5985 etc.) on multiple LAN hosts.",
        ),
        Tip::IdsDnsRule => lang.pick(
            "识别大量子域、超长域名或高失败率的异常 DNS 查询。",
            "Detects abnormal DNS queries with many subdomains, long names or high failure rates.",
        ),
        Tip::IdsIocRule => lang.pick(
            "使用本地 ThreatFox 情报匹配远端 IP 与域名。",
            "Matches remote IPs and domains against the local ThreatFox intelligence.",
        ),
        Tip::IdsIocMinConfidence => lang.pick(
            "只使用 ThreatFox 中置信度不低于该值的条目进行匹配。",
            "Only matches ThreatFox entries whose confidence is at least this value.",
        ),
        Tip::NetworkStatus => lang.pick(
            "网络检测功能开关状态。",
            "Whether network detection is enabled.",
        ),
        Tip::NetworkEngine => lang.pick(
            "Suricata 子进程的运行状态以及是否正在采集。",
            "Suricata child process state and whether it is collecting.",
        ),
        Tip::NetworkSuricataVersion => lang.pick(
            "外置 Suricata 程序版本 / 当前规则集版本。",
            "External Suricata version / active rule set version.",
        ),
        Tip::NetworkRuleCount => lang.pick(
            "当前档位生效的规则数量与档位名称。",
            "Number of active rules and profile name for the current profile.",
        ),
        Tip::NetworkEvents => lang.pick(
            "已处理的 eve.json 事件数 / 因队列满丢弃的事件数。",
            "Processed eve.json events / events dropped because the queue was full.",
        ),
        Tip::NetworkAlerts => lang.pick(
            "未读告警数 / 当前保留的告警总数。",
            "Unread alerts / total alerts currently retained.",
        ),
        Tip::NetworkActiveBlocks => lang.pick(
            "当前生效的临时网络封禁数量。",
            "Number of currently active temporary network blocks.",
        ),
        Tip::NetworkCaptureDevice => lang.pick(
            "当前实际用于捕获的网卡名称，回退时标注。",
            "Adapter actually used for capture, marked when falling back.",
        ),
        Tip::NetworkEve => lang.pick(
            "Suricata eve.json 告警输出文件路径。",
            "Path to the Suricata eve.json alert output file.",
        ),
        Tip::NetworkProfile => lang.pick(
            "档位：Suricata 规则集规模（精选/标准/全量）。",
            "Profile: Suricata rule set size (curated/standard/full).",
        ),
        Tip::NetworkRetention => lang.pick(
            "告警保存天数，超过保留期的告警会被自动清理。",
            "Number of days alerts are kept before automatic pruning.",
        ),
        Tip::NetworkAdapter => lang.pick(
            "Suricata 抓包监听使用的 Npcap 网卡，自动选择会优先活动非回环网卡。",
            "Npcap adapter used by Suricata capture; automatic prefers active non-loopback adapters.",
        ),
        Tip::NetworkCategories => lang.pick(
            "选择启用哪些 Suricata 规则分类对应的告警。",
            "Choose which Suricata rule categories generate alerts.",
        ),
        Tip::NetworkConfidence => lang.pick(
            "告警置信度分数，由事件严重度与进程归因综合估算。",
            "Alert confidence score estimated from severity and process attribution.",
        ),
        Tip::IncidentStatus => lang.pick(
            "事件链功能是否启用，以及事件链引擎是否已启动。",
            "Whether incident correlation is enabled and the incident engine is running.",
        ),
        Tip::IncidentEnabled => lang.pick(
            "事件链功能总开关：关闭后不再聚合新的遥测事件，已有事件链保留。",
            "Master switch: when off, new telemetry events are not correlated; existing incidents are kept.",
        ),
        Tip::IncidentActive => lang.pick(
            "当前仍处于活动状态的事件链数量。",
            "Number of incidents still in active state.",
        ),
        Tip::IncidentProcesses => lang.pick(
            "事件链引擎当前跟踪的进程上下文数量。",
            "Process contexts currently tracked by the incident engine.",
        ),
        Tip::IncidentPending => lang.pick(
            "等待关联到事件链的待处理事件数。",
            "Pending events waiting to be attached to an incident.",
        ),
        Tip::IncidentStoryFires => lang.pick(
            "预置 Story 规则累计命中次数。",
            "Cumulative hits of built-in Story rules.",
        ),
        Tip::IncidentBus => lang.pick(
            "进入事件总线的事件数 / 队列满被丢弃的事件数。",
            "Events published to the telemetry bus / events dropped on full queue.",
        ),
        Tip::IncidentCandidates => lang.pick(
            "等待归因的候选进程数 / 无法归属到已知进程的事件数。",
            "Candidate processes awaiting attribution / events not attributable to a known process.",
        ),
        Tip::IncidentPendingDropped => lang.pick(
            "待处理队列丢弃数 / 事件链达到上限被截断数。",
            "Pending events dropped / incidents truncated at the cap.",
        ),
        Tip::IncidentStory => lang.pick(
            "Story 是预置的多步攻击场景模板：脚本投递、LOLBin C2、阻断规避。",
            "Stories are built-in multi-step attack scenario templates: script delivery, LOLBin C2, block evasion.",
        ),
        Tip::IncidentStoryScript => lang.pick(
            "识别脚本解释器下载并执行后续载荷的行为链。",
            "Detects chains where a script interpreter downloads and executes follow-up payloads.",
        ),
        Tip::IncidentStoryLolbin => lang.pick(
            "识别系统自带程序（LOLBin）被用于外联或执行可疑命令。",
            "Detects system binaries (LOLBins) used for outbound access or suspicious commands.",
        ),
        Tip::IncidentStoryEvasion => lang.pick(
            "识别被阻断后尝试更换地址或端口继续外联的行为。",
            "Detects attempts to reach out via other addresses or ports after being blocked.",
        ),
        Tip::IncidentVerdict => lang.pick(
            "标记事件链的处置结论，并作为节点写入事件链。",
            "Marks the disposition of an incident and records it as a node in the incident.",
        ),
    }
}
