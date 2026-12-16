# 术语表

- 最后校验：2026-12-16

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
| 新程序隔离 | 「guard 命令」「新程序拦截」 | `crates/contracts/src/commands.rs:GUARD_NEW_PROGRAM_BLOCK` | P4 预留给所有者免提权创建动态 WFP 过滤器的命令前缀 | 普通 Write 策略命令 |

| 规则书 | 「规则列表」「rule book」 | `crates/rules/src/model.rs:RuleBook` | 内存规则集合与程序/文件夹/IP 增删、分组、清理操作 | WFP 过滤器 |
| 规则作用范围 | 「协议端口限制」「scope」 | `crates/rules/src/scope.rs:RuleScope` | 规则限定的协议与远端端口范围，可为空表示任意 | 规则有效期 |
| 严格模式 | 「只放行白名单」「strict mode」 | `crates/wfp/src/strict.rs:StrictSession` | 动态 WFP 会话内放行白名单并阻止其它出站连接的模式 | 临时锁网 |
| 临时锁网 | 「定时严格模式」「lockdown」 | `crates/svc/src/rules.rs:RuleManager::lockdown` | 复用严格模式会话并按到期时间自动撤销的定时断网 | 手动严格模式 |
| 提权助手 | 「UAC helper」「elevated-ipc」 | `crates/svc/src/elevated_ipc.rs:run_elevated_ipc` | 界面经 UAC 拉起的 `svc.exe --elevated-ipc` 进程，代发单个写请求 | 服务本体 |
| 连接页汇总 | 「按程序汇总」 | `crates/ui/src/p1.rs:summarize_connections` | 按程序路径或 PID 聚合连接数与远端端点的视图模型 | 原始连接行列表 |

| 历史数据库 | 「记录库」「winappguard.db」 | `crates/history/src/lib.rs:HistoryDb` | 服务端唯一读写的 SQLite 库，存审计与 DNS 历史 | 界面本地设置 |
| 域名推测 | 「域名猜测」「DNS缓存推测」 | `crates/svc/src/records.rs:DomainIndex` | 用系统 DNS 缓存按 IP 与 TTL 推测连接域名的索引 | DNS ETW 查询记录 |
| DNS ETW | 「DNS采集会话」「DnsEtwMonitor」 | `crates/corelib/src/dns_etw.rs:DnsEtwMonitor` | 订阅 Microsoft-Windows-DNS-Client 完成事件的实时会话与多订阅者机制 | 审计 DNS 缓存读取 |
| 本机配置完整性 | 「配置基线」「配置篡改监控」 | `crates/configguard/src/lib.rs:ConfigAnalyzer` | 只读采集 hosts/代理/DNS/策略并与基线比较告警的监控 | 自动配置回滚 |

| 流量统计 | 「流量页」「Traffic」 | `crates/svc/src/traffic.rs:TrafficService` | 基于 Npcap 的按程序/网卡 TCP/UDP 字节与包统计服务 | ETW 事件流、连接表轮询 |
| Npcap 会话 | 「抓包会话」「NpcapSession」 | `crates/npcap/src/session.rs:NpcapSession` | 动态加载 wpcap 后打开的独占抓包句柄，可被 P5/P6 复用 | 静态链接驱动 |
| 端口归属 | 「本地端口映射」「PortOwnerTable」 | `crates/traffic/src/owner.rs:PortOwnerTable` | 通过 TCP/UDP 本地端口表把包映射到 PID 与程序路径 | 五元组流归属 |
| 未归属流量 | 「unattributed」「未知程序流量」 | `crates/traffic/src/aggregator.rs:TrafficAggregator` | 无法匹配本地端口归属的包仍计入网卡统计但单列为未归属 | 伪造程序归属 |
