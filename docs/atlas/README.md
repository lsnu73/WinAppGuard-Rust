# WinAppGuard · 项目地图（atlas）

> 录「代码做什么、在哪、为什么」：功能正文 + 规则 + 理由 + 坑点 + 隐性依赖。
> 最后校验：2026-12-22
> 状态：维护中（P9 收口 + 旧版已修隐患对齐 + C# 6.x 缺口补齐：联网权限、健康度功能总控、通用策略规则页、流量 10 分钟曲线、IP 归属与地理位置、独立 DNS 监控、局域网简化点；新增软件更新检查/下载、版本脚本与 tag 自动构建 Windows 安装包）

## 一句话

用 Rust 与 egui 重写 WinAppGuard Windows 防火墙的工程，以双进程 + 用户态 WFP 封装替代原 C# 实现，目标是压低常驻内存并保持现有安全边界。

## 解决什么问题

原版 C# 服务的常驻内存接近 300 MB，并且常驻拉起 Suricata 等检测子进程。Rust 版把规则、连接查看与检测能力拆成按需启动的模块，默认关闭高开销检测，先把控制面、WFP 过滤封装、日志状态和服务生命周期做扎实。

## 使用方

- 本机桌面用户：通过 egui 界面查看连接、服务状态和设置。
- 运维或安全管理员：以管理员身份安装、启停 Windows 服务并排查日志。
- 后续开发与测试人员：在同一协议、模块宿主和 WFP 封装上维护 P1–P9 功能与后续缺口（文件信誉、IP 归属、健康度与联网权限页等）。

## 业务边界（明确不做什么）

- 不修改原 C# 项目 `C:\Users\wang\Coding\github\winappguard`，Rust 工程独立演进。
- 不使用内核驱动或网络过滤驱动，所有拦截依赖 WFP 用户态 API。
- 受保护进程只禁止被阻止，不禁止被放行。
- P0–P9 已完成：核心防火墙、记录层、配置完整性、流量统计、反扫描（含 UDP/ICMP）、局域网安全（含网关/DHCP 快照与主动扫描）、IDS、网络检测、事件链、受保护模式与交付收口；并新增首次联网拦截询问、健康度页、联网权限页、IP 归属与地理位置查询、独立 DNS 监控（后两者默认关闭）；原新程序联网提醒与独立白名单页已合并下线。Suricata 作为可选外部程序、不随仓库分发；新增设置页软件更新检查与安装包下载（更新地址为占位）、版本控制脚本与 tag 推送自动构建 Windows 安装包的发布流水线；旧 C# 其他缺口留待后续。

## 核心术语

- **控制面**：UI 与服务之间的本地命名管道通信协议、命令和权限边界。
- **子层**：WFP 中本程序固定 GUID 的过滤器分组，所有本程序过滤器挂在其下。
- **模块宿主**：服务内按 order 启停、失败隔离并有限重启模块的运行时。
- **单实例**：基于 `Local\` 命名互斥体的进程互斥约束。
- **安全视图 / 反扫描 / 局域网安全**：分别对应控制面安全类 DTO、SYN 扫描阈值检测服务与二层/邻居/名称解析检测服务。
- **受保护模式 / 首次联网询问 / 事件链**：所有者 ECDSA+DPAPI+nonce 验签边界；未知程序首次出站被拦截后的四选一提示与目标 IP 规则；TelemetryBus→IncidentEngine→SQLite v2 的关联事件链。
- **策略规则 / 功能总控**：可同时选择多程序或全软件、限制方向、配置多个目标 IP 范围与协议端口并显示冲突的通用规则；健康度页直接启停可开关功能的控制入口。
- **独立 DNS 监控 / IP 归属与地理位置 / 健康度 / 联网权限**：默认关闭的独立 Npcap DNS 元数据监控；默认关闭且仅发送公网 IP 的 ipwho.is 地理位置与 Team Cymru 归属提示、基础信息卡片与离线矢量地图详情弹窗；展示进程/DNS 统计、明确模块状态与功能总控的健康度页；按应用查看被禁止/待审批程序并通过右键管理白名单的联网权限页。
- **软件更新 / 版本发布**：设置页手动检查 GitHub Release 新版本并下载安装包到本地 downloads 目录的功能；通过版本脚本更新 Cargo 工作区版本并在推送 tag 后由 GitHub Actions 构建 Windows 安装包、发布 GitHub Release 的流程。

完整词条与代码锚点见 [glossary.md](glossary.md)。

## 怎么读

1. 本文「一句话」「业务边界」——业务背景
2. [architecture.md](architecture.md)——技术栈、目录职责与编码约定
3. [getting-started.md](getting-started.md)——构建、运行、测试和安装服务
4. [features/_index.md](features/_index.md)——功能清单与覆盖度
5. [system-resources.md](system-resources.md)——服务、管道、目录、环境变量和注册表
6. [invariants.md](invariants.md)、[decisions/](decisions/)、[pitfalls/](pitfalls/)、[map.md](map.md)——硬约束、取舍理由、坑点与隐性依赖
7. [interfaces.md](interfaces.md)——第三方服务端点、鉴权、限流与怪癖
8. [file-map.md](file-map.md)——源文件 → 功能反查
8. 既有文档：[重写顺序与耦合分析.md](../重写顺序与耦合分析.md) 记录原 C# 工程分析、重写阶段与低内存约束；[内存基线测量.md](../内存基线测量.md) 记录测量脚本用法、场景表与基线模板。

## 我要改 X，该看哪里（task-router）

| 我的意图 | 先看 |
|---|---|
| 改通信协议、命令清单或权限策略 | [features/控制面协议/控制面协议.md](features/控制面协议/控制面协议.md) |
| 改服务启停、模块宿主或 Windows 服务安装 | [features/服务运行时/服务运行时.md](features/服务运行时/服务运行时.md) |
| 改 WFP 子层、过滤器、程序设计规则或 DACL | [features/WFP过滤封装/WFP过滤封装.md](features/WFP过滤封装/WFP过滤封装.md) |
| 改状态文件、日志、单实例或数据目录 | [features/状态与日志存储/状态与日志存储.md](features/状态与日志存储/状态与日志存储.md) |
| 改界面、规则页、连接页、托盘或开机自启 | [features/界面外壳与连接扫描/界面外壳与连接扫描.md](features/界面外壳与连接扫描/界面外壳与连接扫描.md) |
| 清理防火墙测试数据、保留设置与密钥 | [features/测试数据清理/测试数据清理.md](features/测试数据清理/测试数据清理.md) |
| 改规则模型、分组、导入导出、通用策略规则、方向/多 IP/端口、冲突提示或提权写路径 | [features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md) |
| 改严格模式或临时锁网 | [features/规则管理与严格模式/规则管理与严格模式.md](features/规则管理与严格模式/规则管理与严格模式.md) |
| 改审计、DNS 记录、保留期或历史数据库 | [features/审计与DNS记录/审计与DNS记录.md](features/审计与DNS记录/审计与DNS记录.md) |
| 改本机配置完整性、hosts/代理/DNS 基线告警 | [features/本机配置完整性/本机配置完整性.md](features/本机配置完整性/本机配置完整性.md) |
| 改流量统计、Npcap 抓包、速率曲线或流量归属 | [features/流量统计/流量统计.md](features/流量统计/流量统计.md) |
| 改被禁止联网应用列表、白名单右键或联网权限聚合 | [features/联网权限/联网权限.md](features/联网权限/联网权限.md) |
| 改新程序隔离 guard 命令或已下线提醒兼容 | [features/新程序联网提醒/新程序联网提醒.md](features/新程序联网提醒/新程序联网提醒.md) |
| 改反扫描检测、UDP/ICMP 阈值或入站临时封禁 | [features/反扫描/反扫描.md](features/反扫描/反扫描.md) |
| 改 ARP/DHCP、IPv6、DNS 安全、名称解析、网关/DHCP 快照或局域网主动扫描 | [features/局域网安全/局域网安全.md](features/局域网安全/局域网安全.md) |
| 改独立 DNS 监控、DNS 绕过计数或 TTL 追踪 | [features/独立DNS监控/独立DNS监控.md](features/独立DNS监控/独立DNS监控.md) |
| 改 IP 归属与地理位置查询、离线矢量地图、隐私过滤或设置 | [features/IP归属查询/IP归属查询.md](features/IP归属查询/IP归属查询.md) |
| 改健康度页、功能总控开关、模块状态、模块中文名或进程健康统计 | [features/健康度与程序画像/健康度与程序画像.md](features/健康度与程序画像/健康度与程序画像.md) |
| 改 IDS 规则、IOC、告警处置或封禁 | [features/IDS检测/IDS检测.md](features/IDS检测/IDS检测.md) |
| 改 Suricata 网络检测、eve.json、规则分类或手动封禁 | [features/网络检测/网络检测.md](features/网络检测/网络检测.md) |
| 改事件链 Story、启用开关、TelemetryBus、裁决、导出或 SQLite v2 | [features/事件链/事件链.md](features/事件链/事件链.md) |
| 改受保护模式、签名握手、安装卸载、迁移或 CLI | [features/受保护模式与交付/受保护模式与交付.md](features/受保护模式与交付/受保护模式与交付.md) |
| 改首次联网拦截弹窗、目标 IP 规则或基线 | [features/首次联网拦截询问/首次联网拦截询问.md](features/首次联网拦截询问/首次联网拦截询问.md) |
| 改软件更新检查、安装包下载或更新进度 | [features/软件更新/软件更新.md](features/软件更新/软件更新.md) |
| 改版本脚本、tag 选择、GitHub Release 工作流或 Windows 安装包 | [features/版本发布与安装包/版本发布与安装包.md](features/版本发布与安装包/版本发布与安装包.md) |
| 查系统资源占用与卸载残留 | [system-resources.md](system-resources.md) |
| 查必须遵守的硬约束 | [invariants.md](invariants.md) |
| 改模块前判断会牵连谁 | [map.md](map.md) |
| 查文件属于哪个功能 | [file-map.md](file-map.md) |
| 项目跑不起来 | [getting-started.md](getting-started.md) §环境问题排查 |
| 看后续阶段规划 | [重写顺序与耦合分析.md](../重写顺序与耦合分析.md) |

## 读完还卡住怎么办

- 结构问题先看 [architecture.md](architecture.md) 与对应功能正文，再看 [map.md](map.md) 的隐性依赖。
- 理由类先查功能正文「设计理由 / 已知坑点」与 [decisions/](decisions/)、[pitfalls/](pitfalls/)，仍无再向项目维护者确认。
- 当前没有团队负责人或群信息，仓库问题以代码与提交记录为准。

## 规则、理由与坑点在哪里

硬约束见 [invariants.md](invariants.md)；取舍见 [decisions/](decisions/)，坑点见 [pitfalls/](pitfalls/)，隐性依赖见 [map.md](map.md)。功能正文第 8–10 节只放链接与一句话结论。

## 协作约定

- AI 禁改：不修改原 C# 仓库；不把 `crates/corelib` 改名为 `core`；不取消权限失败关闭、受保护进程保护、服务端令牌提权判定、动态严格模式会话、历史数据库单一服务写入与配置完整性只读告警约束。
- 提交信息：采用 Google Git 提交规范，格式 `<type>(<scope>): <summary>`；文档与相关代码同批提交，不单独提交文档。
- 分支：当前仓库默认分支为 `master`，后续分支策略待团队确认。
