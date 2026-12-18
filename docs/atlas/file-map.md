# 文件 → 功能 反查表

> 只收有业务含义的源文件；生成物、测试、构建脚本、纯配置不收。一文件一行，主归属第二列，其余第三列。
> 功能目录中文名、正文文件名为 <功能名>.md（`features/<功能名>/<功能名>.md`）、链接与路径一致；单元格内避免半角 |，用全角 ｜。
> 本文件只放表格；「按目录浏览」由用户明确要求后运行 render-file-map-tree.sh，生成独立 file-tree.md。

## 文件 → 功能 反查表

| 文件 | 主归属功能 | 次要归属 | 说明 |
|---|---|---|---|
| `crates/contracts/src/lib.rs` | [控制面协议](features/控制面协议/控制面协议.md) | — | 协议版本、管道名、服务名常量与 DTO 导出 |
| `crates/contracts/src/protocol.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 服务运行时 | 帧编解码、请求/响应/状态 DTO 与模块状态枚举 |
| `crates/contracts/src/commands.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 联网权限、新程序联网提醒、反扫描、局域网安全、测试数据清理 | 声明命令与 guard/安全检测/清理命令常量 |
| `crates/contracts/src/policy.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 服务运行时 | 权限等级、客户端身份与命令策略表 |
| `crates/contracts/src/error.rs` | [控制面协议](features/控制面协议/控制面协议.md) | — | 稳定错误码字符串 |
| `crates/contracts/src/client.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 界面外壳与连接扫描 | 命名管道同步客户端 |
| `crates/corelib/src/paths.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | 服务运行时、界面外壳与连接扫描 | 数据目录与环境变量解析 |
| `crates/corelib/src/state_file.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | 界面外壳与连接扫描 | 原子 JSON 状态文件与损坏备份 |
| `crates/corelib/src/event_log.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | — | JSONL 追加、轮转与容错读取 |
| `crates/corelib/src/file_log.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | 服务运行时 | 按天服务日志与过期清理 |
| `crates/corelib/src/single_instance.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | 服务运行时、界面外壳与连接扫描 | 命名互斥体单实例守卫 |
| `crates/corelib/src/clock.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | — | Unix 毫秒与本地时间格式化 |
| `crates/corelib/src/tcp.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | TCP 表扫描、端口解码与进程路径缓存 |
| `crates/corelib/src/file_info.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 读取 PE 版本资源中的公司名称 |
| `crates/wfp/src/lib.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 服务运行时 | WFP 公共导出 |
| `crates/wfp/src/engine.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 服务运行时、反扫描、局域网安全 | WFP 会话、子层、过滤器事务、程序规则与入站 IP 封禁 |
| `crates/wfp/src/dacl.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 服务运行时 | 保护性 SDDL 解析与巡检 |
| `crates/wfp/src/guid.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | — | 子层 GUID、权重与确定性 FilterKey |
| `crates/wfp/src/naming.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | — | 描述前缀生成与特性解析 |
| `crates/wfp/src/protection.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | — | 程序路径校验与受保护进程判定 |
| `crates/wfp/src/error.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | — | WFP 错误映射与展示 |
| `crates/wfp/src/bin/wfp-smoke.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | — | 管理员 WFP 写入 Smoke 工具 |
| `crates/svc/src/lib.rs` | [服务运行时](features/服务运行时/服务运行时.md) | — | 服务库导出 |
| `crates/svc/src/main.rs` | [服务运行时](features/服务运行时/服务运行时.md) | — | 服务 CLI 入口与参数分发 |
| `crates/svc/src/builtin.rs` | [服务运行时](features/服务运行时/服务运行时.md) | WFP过滤封装、新程序联网提醒、反扫描、局域网安全 | storage/wfp/rules/audit/dns/config/traffic/新程序/反扫描/局域网/control-plane 模块适配 |
| `crates/svc/src/module.rs` | [服务运行时](features/服务运行时/服务运行时.md) | — | 模块宿主、失败隔离与有限重启 |
| `crates/svc/src/router.rs` | [服务运行时](features/服务运行时/服务运行时.md) | 控制面协议、联网权限、新程序联网提醒、反扫描、局域网安全、测试数据清理 | 命令路由、注册对账、权限分发与清理命令编排 |
| `crates/svc/src/control_plane.rs` | [服务运行时](features/服务运行时/服务运行时.md) | 控制面协议、新程序联网提醒 | 命名管道服务器、管道 DACL 与客户端权限（owner=elevated） |
| `crates/svc/src/runtime.rs` | [服务运行时](features/服务运行时/服务运行时.md) | — | 运行时组装、停止事件与控制台模式 |
| `crates/svc/src/scm.rs` | [服务运行时](features/服务运行时/服务运行时.md) | — | Windows 服务安装/启停/卸载与分派器 |
| `crates/svc/src/selftest.rs` | [服务运行时](features/服务运行时/服务运行时.md) | 控制面协议 | 临时管道端到端自检 |
| `crates/ui/src/main.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 图形入口、单实例与 `--check` |
| `crates/ui/src/app.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 联网权限、健康度与程序画像、反扫描、局域网安全、状态与日志存储、测试数据清理 | 界面状态、各页面、通用表格、防护页子页签、设置清理入口与搜索 |
| `crates/ui/src/design.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 设计令牌与通用组件（色板、面板、状态条、表单行、徽标、按钮、表格/控件视觉安装、标题粗体角色） |
| `crates/ui/src/refresh.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 反扫描、局域网安全 | 统一刷新调度（含 AntiScan/Lan 任务） |
| `crates/ui/src/i18n.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 中英文文案表 |
| `crates/ui/src/theme.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 主题切换、中文字体与标题粗体字族回退、调用 `design::install` |
| `crates/contracts/src/rules.rs` | [控制面协议](features/控制面协议/控制面协议.md) | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 规则与严格模式 IPC DTO |
| `crates/corelib/src/signature.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | Authenticode 签名校验 |
| `crates/rules/src/lib.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 规则领域库导出 |
| `crates/rules/src/model.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 规则、规则书与批量结果 |
| `crates/rules/src/expiry.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 到期编码解析与过期判断 |
| `crates/rules/src/scope.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 协议与端口范围 |
| `crates/rules/src/naming.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 确定性规则名生成 |
| `crates/rules/src/export.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 规则导入导出文档 |
| `crates/rules/src/folder.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 文件夹 .exe 快照扫描 |
| `crates/rules/src/strict.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | WFP过滤封装 | 严格模式放行名单规划 |
| `crates/svc/src/rules.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 服务运行时 | 规则权威状态与严格模式/锁网状态机 |
| `crates/svc/src/elevated_ipc.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 服务运行时 | UAC 提权助手入口 |
| `crates/ui/src/p1.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 规则管理与严格模式 | 连接筛选汇总与规则状态纯逻辑 |
| `crates/ui/src/elevation.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 界面外壳与连接扫描 | 界面 UAC 提权写命令 |
| `crates/ui/src/autostart.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | HKCU Run 开机自启 |
| `crates/ui/src/tray.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 事件链 | 系统托盘图标、菜单与 tooltip |
| `crates/wfp/src/strict.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 规则管理与严格模式 | 严格模式动态 WFP 会话 |
| `crates/contracts/src/records.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 审计与DNS记录、本机配置完整性 | 审计/DNS/配置完整性 IPC DTO |
| `crates/history/src/lib.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | [事件链](features/事件链/事件链.md)、[测试数据清理](features/测试数据清理/测试数据清理.md) | SQLite 审计/DNS/流量/事件链历史仓储与清空 |
| `crates/configguard/src/lib.rs` | [本机配置完整性](features/本机配置完整性/本机配置完整性.md) | — | 只读配置采集与基线分析 |
| `crates/corelib/src/dnscache.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | — | DNS 客户端缓存读取与域名推测来源 |
| `crates/corelib/src/dns_etw.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | — | DNS Client ETW 实时会话与多订阅者 |
| `crates/svc/src/records.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | 服务运行时 | 审计三源、DNS 服务与设置存储 |
| `crates/svc/src/config_integrity.rs` | [本机配置完整性](features/本机配置完整性/本机配置完整性.md) | 服务运行时 | 配置完整性状态/事件服务 |
| `crates/wfp/src/block_events.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 审计与DNS记录 | WFP CLASSIFY_DROP 事件订阅 |
| `crates/contracts/src/traffic.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 流量统计 | 流量统计 IPC DTO |
| `crates/npcap/src/lib.rs` | [流量统计](features/流量统计/流量统计.md) | — | Npcap crate 导出 |
| `crates/npcap/src/ffi.rs` | [流量统计](features/流量统计/流量统计.md) | — | wpcap 函数签名动态解析 |
| `crates/npcap/src/info.rs` | [流量统计](features/流量统计/流量统计.md) | — | Npcap 定位与版本可用性探测 |
| `crates/npcap/src/library.rs` | [流量统计](features/流量统计/流量统计.md) | — | 动态加载库与设备枚举过滤 |
| `crates/npcap/src/session.rs` | [流量统计](features/流量统计/流量统计.md) | 反扫描、局域网安全 | 可复用独占抓包会话 |
| `crates/npcap/src/packet.rs` | [流量统计](features/流量统计/流量统计.md) | — | TCP/UDP 报文头解析 |
| `crates/traffic/src/lib.rs` | [流量统计](features/流量统计/流量统计.md) | — | 流量 crate 导出 |
| `crates/traffic/src/owner.rs` | [流量统计](features/流量统计/流量统计.md) | — | 本地端口归属表与方向判定 |
| `crates/traffic/src/aggregator.rs` | [流量统计](features/流量统计/流量统计.md) | — | 程序/网卡聚合、速率与 10 分钟曲线 |
| `crates/svc/src/traffic.rs` | [流量统计](features/流量统计/流量统计.md) | 服务运行时 | 流量服务、多网卡线程与持久化 |
| `crates/contracts/src/security.rs` | [控制面协议](features/控制面协议/控制面协议.md) | [新程序联网提醒](features/新程序联网提醒/新程序联网提醒.md)、[反扫描](features/反扫描/反扫描.md)、[局域网安全](features/局域网安全/局域网安全.md) | P4/P5/P6 IPC DTO：`ValueRequest`、`GuardResult`、`AntiScanView`、`LanView`、`SecurityView` 等 |
| `crates/antiscan/src/lib.rs` | [反扫描](features/反扫描/反扫描.md) | — | 反扫描 crate 导出 |
| `crates/antiscan/src/analyzer.rs` | [反扫描](features/反扫描/反扫描.md) | — | 滑动窗口阈值、敏感度与告警冷却 |
| `crates/antiscan/src/packet.rs` | [反扫描](features/反扫描/反扫描.md) | — | Ethernet/VLAN/IP/TCP SYN 头解析 |
| `crates/antiscan/src/local_ip.rs` | [反扫描](features/反扫描/反扫描.md) | — | 本机单播地址枚举 |
| `crates/svc/src/antiscan.rs` | [反扫描](features/反扫描/反扫描.md) | 服务运行时 | 反扫描服务、SYN 抓包线程、事件与临时入站封禁 |
| `crates/lan/src/lib.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | 局域网安全 crate 导出 |
| `crates/lan/src/analyzer.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | 四类局域网分析器、有界设备表与信任查询 |
| `crates/lan/src/packet.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | Ethernet/VLAN/ARP/IPv4/IPv6/ICMPv6/UDP 与 DHCP/DNS/名称解析帧解析 |
| `crates/lan/src/vendor.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | MAC OUI 厂商映射 |
| `crates/lan/src/neighbor.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | 系统 ARP/邻居缓存读取 |
| `crates/lan/src/util.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | MAC/IP 规范化与可用性判定辅助 |
| `crates/svc/src/lan.rs` | [局域网安全](features/局域网安全/局域网安全.md) | 服务运行时 | 局域网服务、抓包线程、状态持久化、网关/DHCP 快照、后台主动扫描与分类安全视图 |
| `crates/svc/src/new_programs.rs` | [新程序联网提醒](features/新程序联网提醒/新程序联网提醒.md) | 服务运行时 | 已下线页面对应的服务端临时阻止动态 WFP 会话与 guard 命令 |
| `crates/contracts/src/ids.rs` | [IDS](features/IDS检测/IDS检测.md) | [控制面协议](features/控制面协议/控制面协议.md) | IDS 设置/告警/抑制/视图与请求 DTO |
| `crates/contracts/src/network.rs` | [网络检测](features/网络检测/网络检测.md) | [控制面协议](features/控制面协议/控制面协议.md) | 网络检测设置/告警/封禁/视图与请求 DTO |
| `crates/contracts/src/incidents.rs` | [事件链](features/事件链/事件链.md) | [控制面协议](features/控制面协议/控制面协议.md) | 事件链 DTO、查询/裁决/配置请求 |
| `crates/contracts/src/prompt.rs` | [首次联网拦截询问](features/首次联网拦截询问/首次联网拦截询问.md) | [控制面协议](features/控制面协议/控制面协议.md) | 首次联网提示 DTO 与配置/决策请求 |
| `crates/contracts/src/protected.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | [控制面协议](features/控制面协议/控制面协议.md) | 签名器 trait、签名字节构造、auth challenge/check DTO |
| `crates/ids/src/lib.rs` | [IDS](features/IDS检测/IDS检测.md) | — | IDS crate 导出 |
| `crates/ids/src/analyzer.rs` | [IDS](features/IDS检测/IDS检测.md) | — | FlowCollector、四类行为规则与抑制/冷却 |
| `crates/ids/src/ioc.rs` | [IDS](features/IDS检测/IDS检测.md) | — | ThreatFox CSV IOC 库与 IP/域名匹配 |
| `crates/netdetect/src/lib.rs` | [网络检测](features/网络检测/网络检测.md) | — | 网络检测 crate 导出 |
| `crates/netdetect/src/eve.rs` | [网络检测](features/网络检测/网络检测.md) | — | eve.json 告警解析/增量读取与规则分类 |
| `crates/netdetect/src/rules.rs` | [网络检测](features/网络检测/网络检测.md) | — | 规则分类拼接、原子写盘与 Suricata yaml 渲染 |
| `crates/netdetect/src/block.rs` | [网络检测](features/网络检测/网络检测.md) | [IDS](features/IDS检测/IDS检测.md) | 网络封禁目标 kind/target 校验 |
| `crates/processmon/src/lib.rs` | [事件链](features/事件链/事件链.md) | [IDS](features/IDS检测/IDS检测.md) | 进程监控 crate 导出 |
| `crates/processmon/src/process_table.rs` | [事件链](features/事件链/事件链.md) | [IDS](features/IDS检测/IDS检测.md) | Toolhelp32 进程表、PID 复用差分与路径查询 |
| `crates/processmon/src/monitor.rs` | [事件链](features/事件链/事件链.md) | [IDS](features/IDS检测/IDS检测.md) | 进程轮询监视线程与启停 |
| `crates/processmon/src/lolbin.rs` | [事件链](features/事件链/事件链.md) | — | LOLBin 规则匹配 |
| `crates/processmon/src/profile.rs` | [事件链](features/事件链/事件链.md) | [健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md)、[测试数据清理](features/测试数据清理/测试数据清理.md) | 程序画像存储、LOLBin 规则字段、原子保存与清空 |
| `crates/incidents/src/lib.rs` | [事件链](features/事件链/事件链.md) | — | 事件链 crate 导出 |
| `crates/incidents/src/bus.rs` | [事件链](features/事件链/事件链.md) | — | 有界 TelemetryBus 双队列与统计 |
| `crates/incidents/src/engine.rs` | [事件链](features/事件链/事件链.md) | [测试数据清理](features/测试数据清理/测试数据清理.md) | 三条 Story 引擎、事件模型、上限与运行态清空 |
| `crates/incidents/src/export.rs` | [事件链](features/事件链/事件链.md) | — | 事件链裁决、JSON/Markdown 导出 |
| `crates/protected/src/lib.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | 受保护模式配置/密钥类型与公共导出 |
| `crates/protected/src/crypto.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | CNG ECDSA P-256 生成/签验与旧 PKCS#8 转换 |
| `crates/protected/src/dpapi.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | DPAPI 用户级加解密 |
| `crates/protected/src/acl.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | 当前用户 SID、所有者 ACL 与管道 SDDL |
| `crates/protected/src/store.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | ProtectedStore 生命周期、旧配置兼容与 OwnerSigner |
| `crates/svc/src/process.rs` | [事件链](features/事件链/事件链.md) | [IDS](features/IDS检测/IDS检测.md)、[健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md)、[联网权限](features/联网权限/联网权限.md)、[测试数据清理](features/测试数据清理/测试数据清理.md)、服务运行时 | 进程/流轮询、画像保存与清空、PID 路径查询、健康度统计、画像与联网权限聚合 |
| `crates/svc/src/network_block.rs` | [网络检测](features/网络检测/网络检测.md) | [IDS](features/IDS检测/IDS检测.md)、服务运行时 | 共享临时封禁服务与动态 WFP 会话 |
| `crates/svc/src/first_request.rs` | [首次联网拦截询问](features/首次联网拦截询问/首次联网拦截询问.md) | [测试数据清理](features/测试数据清理/测试数据清理.md)、服务运行时 | 首次请求守卫、订阅/会话、pending/history、清空与决策 |
| `crates/svc/src/ids_service.rs` | [IDS](features/IDS检测/IDS检测.md) | 服务运行时 | IDS 服务、状态持久化、告警/抑制/封禁 |
| `crates/svc/src/network_detect.rs` | [网络检测](features/网络检测/网络检测.md) | 服务运行时 | 网络检测服务、Suricata 宿主与状态持久化 |
| `crates/svc/src/incident_service.rs` | [事件链](features/事件链/事件链.md) | [测试数据清理](features/测试数据清理/测试数据清理.md)、服务运行时 | 事件链消费、SQLite v2 持久化、裁决与清空 |
| `crates/svc/src/protected_mode.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | 服务运行时 | ProtectedRuntime 验签与一次性 nonce 存储 |
| `crates/svc/src/migration.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | 旧审计 JSONL/旧规则导出迁移与报告 |
| `crates/ui/src/cli.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 完整 CLI 解析/执行、JSON/CSV、doctor、诊断包 |
| `crates/ui/src/icon.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 原版 app.ico 解码为窗口/托盘图标 |
| `crates/wfp/src/first_request.rs` | [首次联网拦截询问](features/首次联网拦截询问/首次联网拦截询问.md) | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 首次请求动态 block-all/允许会话 |
| `crates/contracts/src/dnsmon.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | [控制面协议](features/控制面协议/控制面协议.md) | DNS 监控设置/状态/视图/配置 DTO |
| `crates/contracts/src/process.rs` | [健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md) | [控制面协议](features/控制面协议/控制面协议.md)、[联网权限](features/联网权限/联网权限.md) | 程序画像、进程健康与联网权限 DTO |
| `crates/antiscan/src/dedup.rs` | [反扫描](features/反扫描/反扫描.md) | — | TCP/UDP/ICMP 探针去重（2s/300ms/2s，上限 4096） |
| `crates/antiscan/src/udp_listeners.rs` | [反扫描](features/反扫描/反扫描.md) | — | 活动 UDP 监听端口表（5s 刷新，可注入测试） |
| `crates/dnsmon/src/lib.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | 独立 DNS 监控 crate 导出 |
| `crates/dnsmon/src/bypass.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | DNS 绕过判定与计数（端口 53/853，系统 DNS 列表） |
| `crates/dnsmon/src/system_dns.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | 系统 DNS 服务器枚举与 1 分钟缓存 |
| `crates/dnsmon/src/dns.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | UDP/53 DNS 响应元数据解析（QNAME/QTYPE/A/AAAA 最小 TTL） |
| `crates/dnsmon/src/ttl.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | TTL 追踪器（512 域/30min/短与可疑判定） |
| `crates/dnsmon/src/frame.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | Ethernet/VLAN/raw IP 帧解析与观测入口（不保留原始帧） |
| `crates/dnsmon/src/test_support.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | 合成 DNS 帧测试构造辅助（cfg(test)） |
| `crates/svc/src/dns_monitor.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | [测试数据清理](features/测试数据清理/测试数据清理.md)、[服务运行时](features/服务运行时/服务运行时.md) | DnsMonitorService 独立 Npcap 会话、状态、统计清空与模块（order 45） |
| `crates/lan/src/environment.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | 虚拟网卡过滤、网关/DHCP 环境快照 |
| `crates/lan/src/scan.rs` | [局域网安全](features/局域网安全/局域网安全.md) | [局域网安全](features/局域网安全/局域网安全.md) | 有界主机枚举、ICMP 主动扫描与 NetBIOS 名称解析 |
| `crates/ui/src/ip_ownership.rs` | [IP归属查询](features/IP归属查询/IP归属查询.md) | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | Team Cymru WHOIS 后台查询、隐私过滤与缓存 |
