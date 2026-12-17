# 技术债与历史遗留

> 还债后删行，并刷新关联功能文档「最后校验」；由来是决策时记 `decisions/`，此处只记现状与计划。

| 编号 | 位置 | 问题 | 影响 | 建议处理时机 | 状态 |
|---|---|---|---|---|---|
| TD-01 | `crates/svc/src/scm.rs:uninstall_service` | `--uninstall-service` 已清理 WFP 持久过滤器/子层、保护密钥、数据目录与 Run 项，但未删除运行中的安装目录外其他注册/快捷方式，且失败仅报告 | 非核心残留需人工处理；非 keep-data 的数据清理不可恢复 | 独立安装器阶段统一卸载清单与回滚 | 部分处理 |
| TD-03 | `crates/corelib/src/paths.rs:AppPaths::ui_state_file` | 预留的界面状态文件路径未接入写入 | 配置布局中存在未使用路径 | P1 后续界面状态分页或删除 | 待处理 |
| TD-04 | `crates/svc/src/scm.rs` | 服务安装/启停/卸载无自动化测试，仅人工验收 | SCM 回归依赖手工验证 | P9 安装器或独立测试机阶段补集成测试 | 待处理 |
| TD-05 | `crates/svc/src/rules.rs:RuleManager` | 缺少规则篡改防护：external 删除 WFP 过滤器后不会按 rules-state.json 自动重建 | 第三方清理或误删后实际拦截与规则列表不一致 | 后续补周期性对账 | 待处理 |
| TD-06 | `crates/ui/src/app.rs:rule_add_form` | 界面未暴露协议/端口作用范围控件，旧 C# WFP 过滤器与分组迁移未实现 | 模型/服务支持范围但用户无法从界面设置，历史数据不自动导入 | 后续迁移阶段 | 待处理 |
| TD-07 | `crates/history/src/lib.rs:HistoryDb` | schema 已升 v2（事件链表幂等迁移），`svc --migrate` 支持审计 JSONL 与可解析规则导出迁移；IDS/网络检测/首次请求/局域网等仍用各自 JSON 状态文件，旧不一致规则/分组迁移仅保留源文件 | 事件链已入 SQLite，其余检测历史不能 SQLite 分页；旧 rules.json 无法解析时不自动转换 | 后续补统一检测历史/迁移解析器 | 部分处理 |
| TD-08 | `crates/configguard/src/lib.rs:collect_dns` | DNS 服务器采集直接读 Tcpip Interfaces 注册表键，未过滤 VPN/虚拟网卡；事件 JSONL 无按天裁剪 | 虚拟接口可能导致额外配置项变化，长期事件文件增长 | 后续按反馈细化接口过滤/保留策略 | 待处理 |
| TD-09 | `crates/svc/src/traffic.rs:TrafficService` | `default_route_only=true` 简化实现为第一张活动非回环网卡，未查询真实系统默认路由；Npcap 网卡未过滤 VPN/虚拟接口 | 多网卡环境可能抓错或重复统计部分接口，需用户按网卡表核对 | 后续按实际多网卡反馈接默认路由接口 API | 待处理 |
| TD-10 | `crates/svc/src/control_plane.rs:authorize_and_dispatch` | 受保护模式已实现所有者 SID+签名+nonce，受保护所有者可免 UAC；未启用受保护模式的传统模式仍将提权客户端映射为 owner，guard/告警元数据命令可能走 UAC 且提权客户端可调用 | 普通模式权限边界弱于受保护模式 | 后续按安全评估收紧传统模式或强制安装受保护模式 | 部分处理 |
| TD-11 | `crates/lan/src/analyzer.rs:LanAnalyzer::is_trusted`、`crates/lan/src/neighbor.rs:arp_cache_entries` | 本机地址信任只枚举 IPv4 与 MAC 并固定回环，未覆盖本机 IPv6 适配器地址；ARP 缓存只读取 IPv4 邻居表；主动扫描仅同步合并缓存不发送探测包 | 本机 IPv6 地址可能不被视作自有地址；IPv6 邻居不进入主动扫描结果 | P7 信任地址查询/主动扫描增强时补齐 GetAdaptersAddresses 与邻居表 v2 | 待处理 |
| TD-12 | `crates/ui/src/app.rs:new_programs_page`、`crates/ui/src/tray.rs:TrayHandle::set_tooltip` | 新程序提醒使用应用内横幅与托盘 tooltip，未强制弹出系统托盘气泡；界面中的“已临时阻止/释放”按钮状态仅本地内存维护，不跨界面重启 | 最小化到托盘时可能只看到 tooltip 变化；重启界面后按钮初始文案可能与服务端实际临时阻止状态不一致 | 后续需要系统气泡时接入 Shell_NotifyIcon，或增加服务端查询当前动态阻止列表的命令 | 待处理 |
| TD-13 | `crates/svc/src/process.rs:ProcessService`、`crates/svc/src/incident_service.rs:IncidentService` | 进程表/网络流采用 Toolhelp32 与 TCP 表轮询，未实现 Kernel-Process/Kernel-Network ETW；`ProcessInfo.command_line` 为空；事件链无交互式系统 Toast | 事件时间精度、短连接/子进程归因弱于原 C#，提醒仅为应用内横幅+托盘 tooltip | 后续需要高精度归因或系统通知时再评估 ETW/Toast 实现 | 待处理 |
| TD-14 | `crates/svc/src/network_detect.rs:NetworkDetectionService`、`crates/ids/src/ioc.rs:ThreatFoxIocStore` | 未随包分发 Suricata/ET Open 规则/ThreatFox dataset；未实现硬白名单与 SID→分类索引；默认精选分类含 `other` 与 C# 6.0 不一致；规则/网络告警未自动注入 IDS | 网络检测需用户自备 exe/规则，分类准确度与误报控制弱于 C#；默认关闭时无影响 | 后续发布打包与规则生态补齐时处理 | 待处理 |
| TD-15 | `crates/rules/src/strict.rs:plan_strict_permitted`、`crates/wfp/src/strict.rs:StrictSession` | 严格模式仍按程序整体放行，带协议/端口范围的白名单在严格模式下变成整程序放行（C# 5.15 已修） | 范围白名单在严格模式下放宽范围，属于安全回归 | 高优先级后续补齐 StrictAllowPlanner 范围过滤器 | 待处理 |
| TD-16 | `crates/antiscan/src/analyzer.rs:AntiScanAnalyzer`、`crates/ui/src/app.rs` | 旧 C# 文件信誉（本地哈希/VT/abuse.ch）、IP 归属（Team Cymru 可选）、健康度页、程序画像页、DNS 绕过/TTL、UDP/ICMP 反扫描、规则范围 UI、CSV/HTML 导出 UI、帮助页、卸载器安装体验尚未覆盖 | 部分旧版 6.x 功能与设置缺位，用户无法在 Rust 版看到/配置 | 作为 P10 缺口分批补齐 | 待处理 |
