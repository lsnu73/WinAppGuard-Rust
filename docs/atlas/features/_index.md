# 功能清单

- 最后校验：2026-12-17

> 覆盖度：✅ 已有功能正文与代码；⚠️ 部分覆盖；❌ 尚未实现或未纳入本轮。当前已覆盖 P0–P9、首次联网拦截询问，以及独立 DNS 监控、IP 归属查询、健康度/程序画像、UDP/ICMP 反扫描与局域网简化点；旧 C# 文件信誉/规则范围 UI/CSV 导出等仍未覆盖（见 tech-debt）。

| 功能 | 覆盖度 | 说明 |
|---|---|---|
| [控制面协议](控制面协议/README.md) | ✅ | IPC 帧格式、命令声明、权限策略表、管道客户端与错误码 |
| [服务运行时](服务运行时/README.md) | ✅ | 模块宿主、内置模块、控制面管道、Windows 服务与自检 |
| [WFP过滤封装](WFP过滤封装/README.md) | ✅ | WFP 会话/子层/过滤器、确定性键、DACL、受保护进程与 Smoke 工具 |
| [状态与日志存储](状态与日志存储/README.md) | ✅ | 数据目录、原子状态文件、JSONL 事件日志、按天服务日志、单实例与时钟 |
| [界面外壳与连接扫描](界面外壳与连接扫描/README.md) | ✅ | egui 外壳、状态栏、刷新调度、连接页筛选/汇总/签名/操作、设置、自启、托盘与 TCP 扫描 |
| [规则管理与严格模式](规则管理与严格模式/README.md) | ✅ | 程序/IP/文件夹规则、分组、限时、导入导出、严格模式、临时锁网与提权写路径 |
| [审计与DNS记录](审计与DNS记录/README.md) | ✅ | SQLite 仓储、审计三源、DNS ETW 采集与保留期/查询/清空 |
| [本机配置完整性](本机配置完整性/README.md) | ✅ | hosts/代理/PAC/WinHTTP/策略/DNS 只读采集、基线、变化事件与重新基线 |
| [流量统计](流量统计/README.md) | ✅ | Npcap 动态封装、多网卡 TCP/UDP 计数、按程序聚合、累计持久化与 5 分钟曲线 |
| [新程序联网提醒](新程序联网提醒/README.md) | ✅ | 首次联网记录、基线、提醒队列、临时阻止/释放与白名单操作 |
| [反扫描](反扫描/README.md) | ✅ | Npcap TCP SYN/UDP/ICMP 抓包、UDP 监听过滤/安全阀、滑动窗口阈值、事件与动态 WFP 入站临时封禁 |
| [局域网安全](局域网安全/README.md) | ✅ | ARP/DHCP、IPv6 邻接/DHCPv6、DNS 安全、名称解析、网关/DHCP 快照、虚拟网卡过滤与后台主动扫描 |
| [IDS](IDS检测/README.md) | ✅ | 流/DNS 规则引擎、ThreatFox IOC、告警确认/抑制/清空与临时封禁 |
| [网络检测](网络检测/README.md) | ✅ | eve.json 解析、规则分类/拼接、可选 Suricata 子进程、告警与动态封禁 |
| [事件链](事件链/README.md) | ✅ | TelemetryBus、三条 Story、SQLite v2、裁决与 JSON/Markdown 导出 |
| [受保护模式与交付](受保护模式与交付/README.md) | ✅ | ECDSA+DPAPI+nonce 签名、所有者管道、安装/卸载/迁移、CLI/doctor/诊断包 |
| [首次联网拦截询问](首次联网拦截询问/README.md) | ✅ | 动态首次请求守卫、四选一弹窗决策与目标 IP 规则 |
| [独立DNS监控](独立DNS监控/README.md) | ✅ | 独立可选 Npcap 会话（默认关闭）：DNS 绕过计数与 UDP/53 DNS TTL 追踪，不保存原始报文 |
| [IP归属查询](IP归属查询/README.md) | ✅ | 界面 Team Cymru WHOIS 归属 tooltip，默认关闭、仅发送公网 IP |
| [健康度与程序画像](健康度与程序画像/README.md) | ✅ | 健康度只读页、程序画像只读页与 LOLBin 画像规则 |
| 文件信誉 / 规则范围 UI / CSV 导出 / 帮助页 | ❌ | 旧 C# 6.x 仍有未覆盖项（登记 tech-debt） |
