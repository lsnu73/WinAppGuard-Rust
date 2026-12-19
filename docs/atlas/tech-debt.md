# 技术债与历史遗留

> 还债后删行，并刷新关联功能文档「最后校验」；由来是决策时记 `decisions/`，此处只记现状与计划。

| 编号 | 位置 | 问题 | 影响 | 建议处理时机 | 状态 |
|---|---|---|---|---|---|
| TD-01 | `crates/svc/src/scm.rs:uninstall_service` | `--uninstall-service` 已清理 WFP 持久过滤器/子层、保护密钥、数据目录与 Run 项，但未删除运行中的安装目录外其他注册/快捷方式，且失败仅报告 | 非核心残留需人工处理；非 keep-data 的数据清理不可恢复 | 独立安装器阶段统一卸载清单与回滚 | 部分处理 |
| TD-03 | `crates/corelib/src/paths.rs:AppPaths::ui_state_file` | 预留的界面状态文件路径未接入写入 | 配置布局中存在未使用路径 | P1 后续界面状态分页或删除 | 待处理 |
| TD-04 | `crates/svc/src/scm.rs` | 服务安装/启停/卸载无自动化测试，仅人工验收 | SCM 回归依赖手工验证 | P9 安装器或独立测试机阶段补集成测试 | 待处理 |
| TD-06 | `crates/rules/src/scope.rs:RuleScope` | 原独立白名单页已移除，界面未暴露 IP/文件夹/分组/导入导出与协议/端口作用范围编辑；旧 C# WFP 过滤器与分组迁移未实现 | 模型/服务支持范围与规则管理但用户无法从界面设置，历史数据不自动导入 | 后续按高级规则需求恢复折叠高级规则区或独立页面 | 待处理 |
| TD-07 | `crates/history/src/lib.rs:HistoryDb` | schema 已升 v2（事件链表幂等迁移），`svc --migrate` 支持审计 JSONL 与可解析规则导出迁移；IDS/网络检测/首次请求/局域网等仍用各自 JSON 状态文件，旧不一致规则/分组迁移仅保留源文件 | 事件链已入 SQLite，其余检测历史不能 SQLite 分页；旧 rules.json 无法解析时不自动转换 | 后续补统一检测历史/迁移解析器 | 部分处理 |
| TD-08 | `crates/configguard/src/lib.rs:collect_dns` | DNS 服务器采集直接读 Tcpip Interfaces 注册表键，未过滤 VPN/虚拟网卡；事件 JSONL 无按天裁剪 | 虚拟接口可能导致额外配置项变化，长期事件文件增长 | 后续按反馈细化接口过滤/保留策略 | 待处理 |
| TD-09 | `crates/svc/src/traffic.rs:TrafficService` | `default_route_only=true` 简化实现为第一张活动非回环网卡，未查询真实系统默认路由；Npcap 网卡未过滤 VPN/虚拟接口 | 多网卡环境可能抓错或重复统计部分接口，需用户按网卡表核对 | 后续按实际多网卡反馈接默认路由接口 API | 待处理 |
| TD-10 | `crates/svc/src/control_plane.rs:authorize_and_dispatch` | 受保护模式已实现所有者 SID+签名+nonce，受保护所有者可免 UAC，安装/修复/轮换/重置/卸载已补账户匹配检查、密钥成对原子回滚、服务 DACL 与管理掩码；未启用受保护模式的传统模式仍将提权客户端映射为 owner | 普通模式权限边界弱于受保护模式 | 后续按安全评估收紧传统模式或强制安装受保护模式 | 部分处理 |
| TD-11 | `crates/lan/src/analyzer.rs:LanAnalyzer::is_trusted`、`crates/lan/src/neighbor.rs:arp_cache_entries`、`crates/lan/src/scan.rs` | 已实现非虚拟 IPv4 网卡的 ICMP 主动扫描与 NetBIOS 名称解析、网关/DHCP 环境快照；本机地址信任仍只覆盖 IPv4/MAC/回环，ARP 缓存仅 IPv4 邻居表 | 主动扫描结果仍以 IPv4 邻居为主；本机 IPv6 地址不一定被视作自有地址 | 后续补充 IPv6 邻居表与适配器地址信任 | 部分处理 |
| TD-12 | `crates/contracts/src/commands.rs:GUARD_NEW_PROGRAM_BLOCK`、`crates/svc/src/new_programs.rs:NewProgramGuardService` | 新程序联网提醒页面已下线，服务端 `guard.new-program.block/release` 与动态 WFP 会话仍保留但界面没有临时阻止/释放入口；联网权限页右键加入白名单不会自动关闭已存在的首次请求 pending 弹窗 | 排障与用户可能需要通过首次请求弹窗或规则命令处理，右键加白后弹窗仍需单独决策 | 后续如需恢复临时阻止入口，可在联网权限右键菜单增加“临时阻止并释放”或自动决策对应 pending | 部分处理 |
| TD-13 | `crates/svc/src/process.rs:ProcessService`、`crates/svc/src/incident_service.rs:IncidentService` | 进程表/网络流采用 Toolhelp32 与 TCP 表轮询，未实现 Kernel-Process/Kernel-Network ETW；`ProcessInfo.command_line` 为空；事件链无交互式系统 Toast | 事件时间精度、短连接/子进程归因弱于原 C#，提醒仅为应用内横幅+托盘 tooltip | 后续需要高精度归因或系统通知时再评估 ETW/Toast 实现 | 待处理 |
| TD-14 | `crates/svc/src/network_detect.rs:NetworkDetectionService` | 未随包分发 Suricata/ET Open 规则/ThreatFox dataset（支持检测到 `threatfox-ips.txt`+`threatfox-domains.b64` 时自动追加 3 条 dataset 规则）；规则分类仍为启发式而非完整 SID 索引；默认精选分类含 `other` 与 C# 6.0 不一致；网络告警未自动注入 IDS | 用户需自备 exe/规则/dataset；分类准确度弱于 C#；默认关闭时无影响 | 后续发布打包与规则生态补齐时处理 | 部分处理 |
| TD-16 | `crates/antiscan/src/analyzer.rs:AntiScanAnalyzer`、`crates/ui/src/app/pages/`、`crates/ui/src/ip_ownership.rs`、`crates/svc/src/dns_monitor.rs` | 本轮已补齐 UDP/ICMP 反扫描、健康度页、联网权限页、IP 归属（默认关闭）、独立 DNS 监控（默认关闭）与局域网简化点；旧 C# 文件信誉（本地哈希/VT/abuse.ch）、规则范围 UI、CSV/HTML 导出 UI、帮助页、独立安装器体验仍未覆盖 | 剩余旧版 6.x 功能与设置缺位，用户无法在 Rust 版看到/配置 | 作为后续缺口分批补齐 | 部分处理 |
| TD-18 | `crates/history/src/lib.rs:HistoryDb` | 旧 C# SQLite schema 已支持事务迁移与只读内存副本；迁移不生成额外磁盘备份（依赖 SQLite 事务回滚），旧库只读时写操作仅驻留内存 | 极端情况下迁移中途进程崩溃需依赖 SQLite 日志恢复；非管理员只读运行时新记录不落盘 | 如需更强备份可在迁移前复制 `winappguard.db.legacy-*` | 待处理 |
| TD-17 | `crates/dnsmon/src/dns.rs`、`crates/ui/src/ip_ownership.rs` | 独立 DNS 监控只解析 UDP/53 响应（不解析 TCP DNS、CNAME 语义或 DoH/DoT 内容）；IP 归属仅悬停远端 IP 时查询、仅内存缓存不跨重启，第三方不可达显示 Failed；归属/监控均默认关闭 | 加密 DNS/长 CNAME 场景存在盲区；桌面无持久归属缓存 | 按用户反馈再评估 TCP DNS/DoH 元数据与缓存持久化 | 待处理 |
