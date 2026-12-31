# 术语表

- 最后校验：2026-12-31

> 唯一作用「词 → 代码位置」；一行一实体；别名列收用户原话；锚不到代码的概念进 `README.md`「核心术语」。

## 术语

| 标准术语 | 用户说法（别名） | 代码锚点 | 一句话含义 | 易混淆项 |
|---|---|---|---|---|
| 控制面 | 「UI 调服务的管道」「IPC 服务接口」 | `crates/contracts/src/lib.rs:PIPE_NAME` | UI 与服务之间的本地命名管道协议、命令与权限边界 | WFP 数据面；`WinAppGuardSvc` 服务注册名 |
| 命令策略等级 | 「命令权限」「CommandPolicy」 | `crates/contracts/src/policy.rs:AccessLevel` | 命令声明的 4 级访问要求，默认失败关闭 | 客户端身份权限 `ClientPermissions` |
| 子层 | 「sublayer」「WFP 子层」 | `crates/wfp/src/guid.rs:SUBLAYER_KEY` | 本程序固定的 WFP 过滤器分组，所有本程序过滤器挂在其下 | WFP 层 `OUTBOUND_LAYERS` |
| 过滤器 key | 「FilterKey」「确定性 GUID」 | `crates/wfp/src/guid.rs:build_filter_key` | 由特性、程序路径与层 GUID 生成确定性 WFP 过滤器键 | WFP 返回的 filterId |
| 受保护进程 | 「不能拦的系统进程」 | `crates/wfp/src/protection.rs:protected_reason` | 只允许放行、不允许创建阻止规则的进程集合 | 任意自保护进程 |
| 模块宿主 | 「服务模块管理」「ModuleHost」 | `crates/svc/src/module.rs:ModuleHost` | 按 order 启停服务模块、隔离失败并有限重启的运行时 | Windows 服务控制管理器 SCM |
| 单实例 | 「只能开一个」「互斥体」 | `crates/corelib/src/single_instance.rs:SingleInstance` | 通过 `Local\` 命名互斥体阻止同名进程重复启动的守卫 | 服务名 `WinAppGuardSvc` |
| 新程序隔离 | 「guard 命令」「新程序拦截」 | `crates/contracts/src/commands.rs:GUARD_NEW_PROGRAM_BLOCK` | 所有者临时 WFP 等级的新程序动态阻止/释放命令，当前由提权客户端执行 | 普通 Write 策略命令 |
| 联网权限 | 「被禁止联网的应用」「程序画像」「联网管控」 | `crates/svc/src/process.rs:build_network_permissions` | 按应用聚合规则、首次请求历史与程序画像，展示被禁止/待审批/已允许状态并支持右键管理白名单 | 网络连接；首次联网拦截询问；白名单防火墙 |
| 新程序隔离 | 「guard block」「临时拦截」「新程序临时阻止」 | `crates/svc/src/new_programs.rs:NewProgramGuardService` | 服务端在动态 WFP 会话内为新程序添加非持久阻止过滤器并随停止撤销 | 持久程序规则；联网权限页 |
| 无效进程事件 | 「无效进程」「找不到进程的规则」 | `crates/contracts/src/rules.rs:rule_invalid_program_paths` | 规则引用的程序文件已不存在时产生的事件，在规则页“事件”列与事件详情中展示并可删除对应路径或规则 | 规则冲突 |
| 规则书 | 「规则列表」「rule book」 | `crates/rules/src/model.rs:RuleBook` | 内存规则集合与程序/文件夹/IP 增删、分组、清理操作 | WFP 过滤器 |
| 规则作用范围 | 「协议端口限制」「scope」 | `crates/rules/src/scope.rs:RuleScope` | 规则限定的协议与远端端口范围，可为空表示任意 | 规则有效期 |
| 严格模式 | 「只放行白名单」「strict mode」 | `crates/wfp/src/strict.rs:StrictSession` | 动态 WFP 会话内放行白名单并阻止其它出站连接的模式 | 临时锁网 |
| 临时锁网 | 「定时严格模式」「lockdown」 | `crates/svc/src/rules/strict.rs:RuleManager::lockdown` | 复用严格模式会话并按到期时间自动撤销的定时断网 | 手动严格模式 |
| 提权助手 | 「UAC helper」「elevated-ipc」 | `crates/svc/src/elevated_ipc.rs:run_elevated_ipc` | 界面经 UAC 拉起的 `svc.exe --elevated-ipc` 进程，代发单个写请求 | 服务本体 |
| 连接页汇总 | 「按程序汇总」 | `crates/ui/src/p1.rs:summarize_connections` | 按程序路径或 PID 聚合连接数与远端端点的视图模型 | 原始连接行列表 |
| 历史数据库 | 「记录库」「winappguard.db」 | `crates/history/src/lib.rs:HistoryDb` | 服务端唯一读写的 SQLite 库，存审计与 DNS 历史 | 界面本地设置 |
| 域名推测 | 「域名猜测」「DNS缓存推测」 | `crates/svc/src/records/settings.rs:DomainIndex` | 用系统 DNS 缓存按 IP 与 TTL 推测连接域名的索引 | DNS ETW 查询记录 |
| DNS ETW | 「DNS采集会话」「DnsEtwMonitor」 | `crates/corelib/src/dns_etw.rs:DnsEtwMonitor` | 订阅 Microsoft-Windows-DNS-Client 完成事件的实时会话与多订阅者机制 | 审计 DNS 缓存读取 |
| 本机配置完整性 | 「配置基线」「初始快照」「基线」「配置篡改监控」 | `crates/configguard/src/lib.rs:ConfigAnalyzer` | 只读采集 hosts/代理/DNS/策略并与基线比较告警的监控，界面把首次采集参考值显示为“初始快照” | 自动配置回滚 |
| 流量统计 | 「流量页」「Traffic」 | `crates/svc/src/traffic.rs:TrafficService` | 基于 Npcap 的按程序/网卡 TCP/UDP 字节与包统计服务 | ETW 事件流、连接表轮询 |
| Npcap 会话 | 「抓包会话」「NpcapSession」 | `crates/npcap/src/session.rs:NpcapSession` | 动态加载 wpcap 后打开的独占抓包句柄，可被 P5/P6 复用 | 静态链接驱动 |
| 端口归属 | 「本地端口映射」「PortOwnerTable」 | `crates/traffic/src/owner.rs:PortOwnerTable` | 通过 TCP/UDP 本地端口表把包映射到 PID 与程序路径 | 五元组流归属 |
| 未归属流量 | 「unattributed」「未知程序流量」 | `crates/traffic/src/aggregator.rs:TrafficAggregator` | 无法匹配本地端口归属的包仍计入网卡统计但单列为未归属 | 伪造程序归属 |
| 反扫描分析器 | 「端口扫描检测」「SYN 阈值」 | `crates/antiscan/src/analyzer.rs:AntiScanAnalyzer` | 按来源维护滑动窗口，统计不同本地端口/本机地址并受冷却约束产出告警 | 普通连接扫描 |
| 入站临时封禁 | 「反扫描封禁」「Antiscan block」 | `crates/svc/src/antiscan.rs:AntiScanService` | 在动态 WFP 会话内针对入站源 IP 写入非持久阻止并按 TTL 清理的服务 | 持久 IP 黑名单规则 |
| 局域网安全分析器 | 「LAN analyzer」「局域网探针」 | `crates/lan/src/analyzer.rs:LanAnalyzer` | 解析局域网帧并输出设备表与 ARP/DHCP/IPv6/DNS/名称解析告警草稿的纯领域组件 | 主动扫描工具 |
| 分类安全视图 | 「SecurityView」「IPv6/DNS/名称解析安全页」 | `crates/contracts/src/security.rs:SecurityView` | 局域网服务按事件类别过滤后的安全页面数据结构 | 完整 LAN 设备视图 |
| 受保护模式 | 「所有者签名」「protected-mode」 | `crates/protected/src/store.rs:ProtectedStore` | 所有者 SID+ECDSA P-256+DPAPI+一次性 nonce 验签与所有者 ACL 的安全边界；设置页按钮经 `svc.exe --enable-protected-mode`/`--disable-protected-mode` 开关 | 普通模式提权映射 |
| 启动权限 | 「以后启动时以管理员身份运行」「以后都以管理员运行」「run_as_admin」 | `crates/ui/src/app.rs:run_as_admin_enabled` | 设置页持久化的启动策略，开启后下次普通图形启动才请求 UAC 提权重启；默认关闭并显示非强制权限提醒 | 受保护模式；单次 UAC 提权 |
| 事件链 | 「Incident」「Story」 | `crates/incidents/src/engine.rs:IncidentEngine` | 由进程/流/DNS/告警/阻断聚合出的多步 Story、节点、边与裁决 | 单条 IDS/Suricata 告警 |
| 遥测总线 | 「TelemetryBus」「事件总线」 | `crates/incidents/src/bus.rs:TelemetryBus` | 面向事件链引擎的有界 priority/bulk 双队列，满时丢弃并计数 | mpsc 通道 |
| IDS | 「Flow IDS」「行为检测」 | `crates/ids/src/analyzer.rs:IdsAnalyzer` | 基于 flow/DNS 滑动窗口的 beaconing/scan/lateral/dns/IOC 告警分析器 | Suricata 网络检测 |
| ThreatFox IOC | 「IOC 库」「ThreatFox」「full.csv」「IOC 数据」 | `crates/ids/src/ioc.rs:ThreatFoxIocStore` | 本地 CSV 解析与 IP/域名 IOC 匹配、置信度过滤与旧库保留；文件加载流式解析不保留原文且关闭 IDS 时由 `clear` 释放；缺失时由界面显示期望路径并经 `write.ids.import-ioc` 导入 full.csv | 在线威胁情报查询 |
| ET Open 规则包 | 「ET Open 规则」「规则包」「规则文件」 | `crates/netdetect/src/rules.rs:install_rules_source` | 从 `.tar.gz`/`.tgz` 或单个 `.rules` 导入并映射为 `rules/standard/<category>.rules` 的 Suricata 规则集合 | Suricata 可执行程序；ThreatFox dataset |
| 捕获网卡 | 「抓包网卡」「捕获网卡显示名」「网卡 ID」 | `crates/svc/src/network_detect.rs:device_display_name` | 网络检测统计与下拉展示的 Npcap 设备描述名称，Suricata 配置仍使用设备 ID | `\Device\NPF_...` 设备 ID |
| 网络检测 | 「Suricata 检测」「eve.json 告警」 | `crates/svc/src/network_detect.rs:NetworkDetectionService` | 管理可选 Suricata 子进程、规则拼接、eve 增量读取与手动封禁的服务 | IDS 行为分析 |
| 首次联网拦截询问 | 「首次请求弹窗」「first-request prompt」 | `crates/svc/src/first_request.rs:FirstRequestGuardService` | 白名单防火墙服务：默认拦截未放行程序出站并生成联网申请提示，支持开关、局域网放行与决策规则 | 联网权限；新程序隔离 |
| 白名单防火墙 | 「防火墙开关」「默认拦截」「局域网流量」 | `crates/wfp/src/first_request.rs:FirstRequestSession` | 默认拦截全部出站，仅放行内置系统进程、持久 Allow 规则与用户开启的局域网范围的动态 WFP 会话 | 严格模式、普通 Allow/Block 规则 |
| 策略规则 | 「对所有软件生效的规则」「多软件/IP/端口规则」「方向限制规则」 | `crates/rules/src/model.rs:Rule::new_policy` | 通用规则：多程序或全软件、目标 IP 范围、协议端口、出站/入站方向与允许/阻止动作，按条件展开为 WFP 过滤器并提示冲突 | 旧程序整规则、目标IP规则、严格模式 |
| 目标IP范围 | 「192.168.1.1/24」「起止 IP 范围」 | `crates/contracts/src/iprange.rs:parse_ip_range_entry` | 单 IP、CIDR 或起止地址的规范化条目，拒绝回环/组播/未指定等禁止地址 | 旧单远端 IP 规则字段 |
| 功能总控 | 「总控中心」「功能开关表」 | `crates/contracts/src/features.rs:TOGGLEABLE_FEATURES` | 健康度页中展示可开关模块状态并通过统一写命令启停功能的能力 | 模块宿主启停；设置页单功能开关 |
| 目标IP规则 | 「仅允许目标」「remote_ip 规则」 | `crates/rules/src/model.rs:Rule::new_program_target` | 同时匹配程序路径与远端 IP 的规则；Allow 表示仅允许该目标，Block 表示仅阻止该目标 | 程序整规则、IP 黑名单、策略规则 |
| 主题模式 | 「跟随系统」「浅色/深色主题」 | `crates/ui/src/theme.rs:ThemeMode` | 界面主题三档（Auto/Light/Dark），Auto 读取系统 AppsUseLightTheme | 仅深色切换 |
| 设计令牌 | 「design.rs」「色板」「design tokens」 | `crates/ui/src/design.rs:Palette` | 浅/深双色板与通用界面组件的唯一定义来源，所有页面经 `design::*` 取色与排版 | 页面内写死的颜色与布局 |
| 事件链裁决 | 「误报/已解决/允许/阻断」 | `crates/incidents/src/export.rs:verdict_incident` | 对事件链追加 verdict 节点/边并更新状态的显式裁决 | 告警已读/抑制 |
| 诊断包 | 「diagnostic bundle」「doctor」 | `crates/ui/src/cli.rs:run` | CLI 输出的状态/健康检查/环境/日志副本目录，不含私钥与受保护配置 | 服务数据备份 |
| 严格模式范围放行 | 「按范围白名单」「StrictAllowEntry」 | `crates/rules/src/strict.rs:plan_strict_entries` | 将允许规则整理为(程序, RuleScope)条目，Any 覆盖窄范围、extras 强制 Any、跳过 remote_ip | 整程序放行 |
| 规则篡改巡检 | 「篡改防护」「CheckTamper」 | `crates/svc/src/rules/manager.rs:RuleManager::check_tamper` | 周期对比内存规则与 WFP 实际过滤器/子层，缺失时重建并刷新严格模式 | 正常规则写入 |
| 高PPS采样估算 | 「流量采样」「sampled」 | `crates/svc/src/traffic.rs:sample_factor_for_pps` | 采样前 PPS 超过 20 万时按 2/4/8/16 因子仅解析部分包并放大字节，界面标注估算 | 精确流量统计 |
| 审计迁移状态 | 「audit_jsonl_migrated」「审计迁移」 | `crates/history/src/history/audit.rs:HistoryDb::audit_migration_state` | SQLite meta 中记录旧 JSONL 审计迁移完成/坏行/备份挂起状态的幂等标记 | 审计业务记录 |
| 运行时修剪 | 「PruneRuntimeState」「局域网TTL」 | `crates/lan/src/analyzer.rs:LanAnalyzer::prune_runtime_state` | 按 30 分钟 TTL 与上限清理局域网运行时观察字典与冷却 | 显式重置基线 |
| DNS 绕过 | 「DNS bypass」 | `crates/dnsmon/src/bypass.rs:BypassDetector` | 出站端口 53/853 且远端不在本机系统 DNS 列表的元数据观测，只计数不阻断 | 系统 DNS 正常查询 |
| DNS TTL 追踪 | 「TTL tracker」「short/suspicious」 | `crates/dnsmon/src/ttl.rs:TtlTracker` | UDP/53 DNS 响应域名最小 TTL 聚合；短 <=60s，suspicious=短且 IP 变化或 TTL 差 >=60 | 缓存命中本身 |
| 独立 DNS 监控 | 「独立可选 DNS 监控」 | `crates/svc/src/dns_monitor.rs:DnsMonitorService` | 默认关闭的独立 Npcap 会话，统计 DNS 绕过与 TTL，仅保存开关、不落原始报文 | 流量统计/审计 DNS 记录 |
| IP 归属 | 「Team Cymru」「whois.cymru.com」 | `crates/ui/src/ip_ownership.rs:IpOwnershipService` | 默认关闭的界面后台 WHOIS 查询，仅发送公网 IP，结果缓存后用于远端 IP 提示并补充 ASN、网段、注册局 | 本地地址判定/未开启；IP 地理位置 |
| IP 地理位置 | 「可视化显示 IP 的地理位置」「IP 地图」「IP 详情弹窗」「基础信息/地理位置」 | `crates/ui/src/ip_geo.rs:IpGeoService` | 开启后通过 ipwho.is 查询公网 IP 实际接入地、运营商与经纬度，并在详情弹窗中用离线矢量地图展示 | IP 归属；在线地图瓦片 |
| 离线矢量地图 | 「离线地图」「矢量地图」「省界线/城市点位」 | `crates/ui/src/ip_geo/map.rs:paint_map` | 基于内嵌 Natural Earth 国家、省界与城市数据在 egui 中本地绘制的可缩放地图，不发起瓦片或静态图请求 | 在线地图瓦片/静态图 |
| 健康度 | 「health page」 | `crates/ui/src/app/pages/health.rs:health_page` | 只读汇总进程监控、DNS 绕过/TTL、检测摘要与模块健康，并提供功能总控开关，模块状态区分已关闭/未采集/异常/停止 | 联网权限/设置页 |
| 程序画像 | 「Program profile」 | `crates/processmon/src/profile.rs:ProgramProfile` | 服务端记录程序路径/首次最近时间/运行次数/子进程/端口/域名/LOLBin 规则，供联网权限页聚合；界面不再单独展示画像页 | 进程表快照；联网权限 |
| 虚拟网卡过滤 | 「virtual adapter filter」 | `crates/lan/src/environment.rs:is_virtual_adapter` | 按名称/描述关键词排除虚拟适配器（VPN 保留），用于局域网抓包与主动扫描 | 流量统计网卡选择 |
| 主动扫描 | 「Scan now」 | `crates/lan/src/scan.rs:scan_lan` | 按适配器掩码有界枚举（<=1024）并 ICMP 探测+读 ARP 表，服务后台单飞执行可停止 | 被动抓包设备发现 |
| 网关/DHCP 快照 | 「gateways」「dhcp_servers」 | `crates/lan/src/environment.rs:snapshot_environment` | 只读枚举适配器网关、DHCP 服务器、DNS 与租期并在界面展示 | 修改系统网络配置 |
| 测试数据清理 | 「导出/清理」「删除软件产生的数据」「清理防火墙测试数据」「导出规则与配置」「导入规则与配置」 | `crates/ui/src/app/background.rs:spawn_cleanup_test_data`、`crates/ui/src/app/background.rs:spawn_export_configuration`、`crates/ui/src/app/background.rs:spawn_import_configuration` | 设置页“导出/清理”面板：导出规则与配置到用户选择路径、导入并应用配置、经提权命令清空服务模块数据并删除本地生成数据，保留界面设置、受保护模式密钥与数据库文件 | 卸载服务；受保护模式密钥删除；普通规则导出 |
| 软件更新 | 「更新功能」「检查更新」「下载版本」「下载更新」 | `crates/ui/src/update.rs:fetch_latest_release` | 设置页手动检查 GitHub Release 新版本、按 Markdown 渲染版本说明、下载安装包并在下载完成后自动启动安装程序与退出旧界面的能力 | 静默升级；服务在线状态 |
| 版本发布脚本 | 「版本控制脚本」「release-version」 | `scripts/release-version.mjs:runCli` | 更新 Cargo 工作区版本、校验一致性并按需提交与打 tag 的维护脚本 | GitHub Release 工作流；cargo publish |
