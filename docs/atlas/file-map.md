# 文件 → 功能 反查表

> 只收有业务含义的源文件；生成物、测试、构建脚本、纯配置不收。一文件一行，主归属第二列，其余第三列。
> 功能目录中文名、正文固定 README.md、链接与路径一致；单元格内避免半角 |，用全角 ｜。
> 本文件只放表格；「按目录浏览」由用户明确要求后运行 render-file-map-tree.sh，生成独立 file-tree.md。

## 文件 → 功能 反查表

| 文件 | 主归属功能 | 次要归属 | 说明 |
|---|---|---|---|
| `crates/contracts/src/lib.rs` | [控制面协议](features/控制面协议/README.md) | — | 协议版本、管道名、服务名常量与 DTO 导出 |
| `crates/contracts/src/protocol.rs` | [控制面协议](features/控制面协议/README.md) | — | 帧编解码与请求/响应/状态 DTO |
| `crates/contracts/src/commands.rs` | [控制面协议](features/控制面协议/README.md) | 新程序联网提醒、反扫描、局域网安全 | 声明命令与 guard/安全检测命令常量 |
| `crates/contracts/src/policy.rs` | [控制面协议](features/控制面协议/README.md) | 服务运行时 | 权限等级、客户端身份与命令策略表 |
| `crates/contracts/src/error.rs` | [控制面协议](features/控制面协议/README.md) | — | 稳定错误码字符串 |
| `crates/contracts/src/client.rs` | [控制面协议](features/控制面协议/README.md) | 界面外壳与连接扫描 | 命名管道同步客户端 |
| `crates/corelib/src/paths.rs` | [状态与日志存储](features/状态与日志存储/README.md) | 服务运行时、界面外壳与连接扫描 | 数据目录与环境变量解析 |
| `crates/corelib/src/state_file.rs` | [状态与日志存储](features/状态与日志存储/README.md) | 界面外壳与连接扫描 | 原子 JSON 状态文件与损坏备份 |
| `crates/corelib/src/event_log.rs` | [状态与日志存储](features/状态与日志存储/README.md) | — | JSONL 追加、轮转与容错读取 |
| `crates/corelib/src/file_log.rs` | [状态与日志存储](features/状态与日志存储/README.md) | 服务运行时 | 按天服务日志与过期清理 |
| `crates/corelib/src/single_instance.rs` | [状态与日志存储](features/状态与日志存储/README.md) | 服务运行时、界面外壳与连接扫描 | 命名互斥体单实例守卫 |
| `crates/corelib/src/clock.rs` | [状态与日志存储](features/状态与日志存储/README.md) | — | Unix 毫秒与本地时间格式化 |
| `crates/corelib/src/tcp.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/README.md) | — | TCP 表扫描、端口解码与进程路径缓存 |
| `crates/wfp/src/lib.rs` | [WFP过滤封装](features/WFP过滤封装/README.md) | 服务运行时 | WFP 公共导出 |
| `crates/wfp/src/engine.rs` | [WFP过滤封装](features/WFP过滤封装/README.md) | 服务运行时、反扫描、局域网安全 | WFP 会话、子层、过滤器事务、程序规则与入站 IP 封禁 |
| `crates/wfp/src/dacl.rs` | [WFP过滤封装](features/WFP过滤封装/README.md) | 服务运行时 | 保护性 SDDL 解析与巡检 |
| `crates/wfp/src/guid.rs` | [WFP过滤封装](features/WFP过滤封装/README.md) | — | 子层 GUID、权重与确定性 FilterKey |
| `crates/wfp/src/naming.rs` | [WFP过滤封装](features/WFP过滤封装/README.md) | — | 描述前缀生成与特性解析 |
| `crates/wfp/src/protection.rs` | [WFP过滤封装](features/WFP过滤封装/README.md) | — | 程序路径校验与受保护进程判定 |
| `crates/wfp/src/error.rs` | [WFP过滤封装](features/WFP过滤封装/README.md) | — | WFP 错误映射与展示 |
| `crates/wfp/src/bin/wfp-smoke.rs` | [WFP过滤封装](features/WFP过滤封装/README.md) | — | 管理员 WFP 写入 Smoke 工具 |
| `crates/svc/src/lib.rs` | [服务运行时](features/服务运行时/README.md) | — | 服务库导出 |
| `crates/svc/src/main.rs` | [服务运行时](features/服务运行时/README.md) | — | 服务 CLI 入口与参数分发 |
| `crates/svc/src/builtin.rs` | [服务运行时](features/服务运行时/README.md) | WFP过滤封装、新程序联网提醒、反扫描、局域网安全 | storage/wfp/rules/audit/dns/config/traffic/新程序/反扫描/局域网/control-plane 模块适配 |
| `crates/svc/src/module.rs` | [服务运行时](features/服务运行时/README.md) | — | 模块宿主、失败隔离与有限重启 |
| `crates/svc/src/router.rs` | [服务运行时](features/服务运行时/README.md) | 控制面协议、新程序联网提醒、反扫描、局域网安全 | 命令路由、注册对账与权限分发 |
| `crates/svc/src/control_plane.rs` | [服务运行时](features/服务运行时/README.md) | 控制面协议、新程序联网提醒 | 命名管道服务器、管道 DACL 与客户端权限（owner=elevated） |
| `crates/svc/src/runtime.rs` | [服务运行时](features/服务运行时/README.md) | — | 运行时组装、停止事件与控制台模式 |
| `crates/svc/src/scm.rs` | [服务运行时](features/服务运行时/README.md) | — | Windows 服务安装/启停/卸载与分派器 |
| `crates/svc/src/selftest.rs` | [服务运行时](features/服务运行时/README.md) | 控制面协议 | 临时管道端到端自检 |
| `crates/ui/src/main.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/README.md) | — | 图形入口、单实例与 `--check` |
| `crates/ui/src/app.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/README.md) | 新程序联网提醒、反扫描、局域网安全、状态与日志存储 | 界面状态、各页面、防护页子页签、设置与搜索 |
| `crates/ui/src/refresh.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/README.md) | 反扫描、局域网安全 | 统一刷新调度（含 AntiScan/Lan 任务） |
| `crates/ui/src/i18n.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/README.md) | — | 中英文文案表 |
| `crates/ui/src/theme.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/README.md) | — | 主题切换与中文字体回退 |
| `crates/contracts/src/rules.rs` | [控制面协议](features/控制面协议/README.md) | [规则管理与严格模式](features/规则管理与严格模式/README.md) | 规则与严格模式 IPC DTO |
| `crates/corelib/src/signature.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/README.md) | — | Authenticode 签名校验 |
| `crates/rules/src/lib.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | — | 规则领域库导出 |
| `crates/rules/src/model.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | — | 规则、规则书与批量结果 |
| `crates/rules/src/expiry.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | — | 到期编码解析与过期判断 |
| `crates/rules/src/scope.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | — | 协议与端口范围 |
| `crates/rules/src/naming.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | — | 确定性规则名生成 |
| `crates/rules/src/export.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | — | 规则导入导出文档 |
| `crates/rules/src/folder.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | — | 文件夹 .exe 快照扫描 |
| `crates/rules/src/strict.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | WFP过滤封装 | 严格模式放行名单规划 |
| `crates/svc/src/rules.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | 服务运行时 | 规则权威状态与严格模式/锁网状态机 |
| `crates/svc/src/elevated_ipc.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | 服务运行时 | UAC 提权助手入口 |
| `crates/ui/src/p1.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/README.md) | 规则管理与严格模式 | 连接筛选汇总与规则状态纯逻辑 |
| `crates/ui/src/elevation.rs` | [规则管理与严格模式](features/规则管理与严格模式/README.md) | 界面外壳与连接扫描 | 界面 UAC 提权写命令 |
| `crates/ui/src/autostart.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/README.md) | — | HKCU Run 开机自启 |
| `crates/ui/src/tray.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/README.md) | 新程序联网提醒 | 系统托盘图标、菜单与 tooltip |
| `crates/wfp/src/strict.rs` | [WFP过滤封装](features/WFP过滤封装/README.md) | 规则管理与严格模式 | 严格模式动态 WFP 会话 |
| `crates/contracts/src/records.rs` | [控制面协议](features/控制面协议/README.md) | 审计与DNS记录、本机配置完整性 | 审计/DNS/配置完整性 IPC DTO |
| `crates/history/src/lib.rs` | [审计与DNS记录](features/审计与DNS记录/README.md) | — | SQLite 审计/DNS 历史仓储 |
| `crates/configguard/src/lib.rs` | [本机配置完整性](features/本机配置完整性/README.md) | — | 只读配置采集与基线分析 |
| `crates/corelib/src/dnscache.rs` | [审计与DNS记录](features/审计与DNS记录/README.md) | — | DNS 客户端缓存读取与域名推测来源 |
| `crates/corelib/src/dns_etw.rs` | [审计与DNS记录](features/审计与DNS记录/README.md) | — | DNS Client ETW 实时会话与多订阅者 |
| `crates/svc/src/records.rs` | [审计与DNS记录](features/审计与DNS记录/README.md) | 服务运行时 | 审计三源、DNS 服务与设置存储 |
| `crates/svc/src/config_integrity.rs` | [本机配置完整性](features/本机配置完整性/README.md) | 服务运行时 | 配置完整性状态/事件服务 |
| `crates/wfp/src/block_events.rs` | [WFP过滤封装](features/WFP过滤封装/README.md) | 审计与DNS记录 | WFP CLASSIFY_DROP 事件订阅 |
| `crates/contracts/src/traffic.rs` | [控制面协议](features/控制面协议/README.md) | 流量统计 | 流量统计 IPC DTO |
| `crates/npcap/src/lib.rs` | [流量统计](features/流量统计/README.md) | — | Npcap crate 导出 |
| `crates/npcap/src/ffi.rs` | [流量统计](features/流量统计/README.md) | — | wpcap 函数签名动态解析 |
| `crates/npcap/src/info.rs` | [流量统计](features/流量统计/README.md) | — | Npcap 定位与版本可用性探测 |
| `crates/npcap/src/library.rs` | [流量统计](features/流量统计/README.md) | — | 动态加载库与设备枚举过滤 |
| `crates/npcap/src/session.rs` | [流量统计](features/流量统计/README.md) | 反扫描、局域网安全 | 可复用独占抓包会话 |
| `crates/npcap/src/packet.rs` | [流量统计](features/流量统计/README.md) | — | TCP/UDP 报文头解析 |
| `crates/traffic/src/lib.rs` | [流量统计](features/流量统计/README.md) | — | 流量 crate 导出 |
| `crates/traffic/src/owner.rs` | [流量统计](features/流量统计/README.md) | — | 本地端口归属表与方向判定 |
| `crates/traffic/src/aggregator.rs` | [流量统计](features/流量统计/README.md) | — | 程序/网卡聚合、速率与 5 分钟曲线 |
| `crates/svc/src/traffic.rs` | [流量统计](features/流量统计/README.md) | 服务运行时 | 流量服务、多网卡线程与持久化 |
| `crates/contracts/src/security.rs` | [控制面协议](features/控制面协议/README.md) | [新程序联网提醒](features/新程序联网提醒/README.md)、[反扫描](features/反扫描/README.md)、[局域网安全](features/局域网安全/README.md) | P4/P5/P6 IPC DTO：`ValueRequest`、`GuardResult`、`AntiScanView`、`LanView`、`SecurityView` 等 |
| `crates/antiscan/src/lib.rs` | [反扫描](features/反扫描/README.md) | — | 反扫描 crate 导出 |
| `crates/antiscan/src/analyzer.rs` | [反扫描](features/反扫描/README.md) | — | 滑动窗口阈值、敏感度与告警冷却 |
| `crates/antiscan/src/packet.rs` | [反扫描](features/反扫描/README.md) | — | Ethernet/VLAN/IP/TCP SYN 头解析 |
| `crates/antiscan/src/local_ip.rs` | [反扫描](features/反扫描/README.md) | — | 本机单播地址枚举 |
| `crates/svc/src/antiscan.rs` | [反扫描](features/反扫描/README.md) | 服务运行时 | 反扫描服务、SYN 抓包线程、事件与临时入站封禁 |
| `crates/lan/src/lib.rs` | [局域网安全](features/局域网安全/README.md) | — | 局域网安全 crate 导出 |
| `crates/lan/src/analyzer.rs` | [局域网安全](features/局域网安全/README.md) | — | 四类局域网分析器、有界设备表与信任查询 |
| `crates/lan/src/packet.rs` | [局域网安全](features/局域网安全/README.md) | — | Ethernet/VLAN/ARP/IPv4/IPv6/ICMPv6/UDP 与 DHCP/DNS/名称解析帧解析 |
| `crates/lan/src/vendor.rs` | [局域网安全](features/局域网安全/README.md) | — | MAC OUI 厂商映射 |
| `crates/lan/src/neighbor.rs` | [局域网安全](features/局域网安全/README.md) | — | 系统 ARP/邻居缓存读取 |
| `crates/lan/src/util.rs` | [局域网安全](features/局域网安全/README.md) | — | MAC/IP 规范化与可用性判定辅助 |
| `crates/svc/src/lan.rs` | [局域网安全](features/局域网安全/README.md) | 服务运行时 | 局域网服务、抓包线程、状态持久化与分类安全视图 |
| `crates/svc/src/new_programs.rs` | [新程序联网提醒](features/新程序联网提醒/README.md) | 服务运行时 | 新程序临时阻止动态 WFP 会话服务 |
| `crates/ui/src/new_programs.rs` | [新程序联网提醒](features/新程序联网提醒/README.md) | 界面外壳与连接扫描 | 首次联网记录存储、基线、提醒冷却与搜索过滤 |
