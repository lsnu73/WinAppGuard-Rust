# 流量统计唯一口径使用Npcap

- 状态：已采纳
- 关联约束：INV-013
- 关联坑点：[../pitfalls/Npcap设备flags常量与实机相反.md](../features/流量统计/pitfalls/Npcap设备flags常量与实机相反.md)

## 背景

项目需要按网卡与按程序统计 TCP/UDP 字节和包数。可选数据源有内核网络 ETW、Npcap 抓包以及连接表轮询；原 C# 版存在 ETW 近似累计与 Npcap 精确统计两套口径，容易数字不一致。计划明确要求不要把 ETW 流路径当字节累加器，并让 P5/P6 复用同一会话封装。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：动态加载 Npcap `wpcap.dll`，封装 `NpcapLibrary`/`NpcapSession` 供 P3/P5/P6 复用；流量字节与包计数只由 Npcap 包头解析产生 | 口径唯一；能按网卡与包方向计数；不依赖 ETW 会话；Npcap 缺失可明确降级 | 需要用户安装 Npcap；多网卡会话占用句柄/缓冲；非管理员有时无法打开某些网卡 |
| B：用 `Microsoft-Windows-Kernel-Network` ETW 事件累加字节 | 无需 Npcap 驱动，事件带 PID | 事件为连接级近似，短连接漏计，无法按网卡精确统计；与规则/IDS 的 ETW 订阅耦合 |
| C：连接表轮询 | 实现简单、无外部依赖 | 只有连接存在性，没有真实字节/包数，无法做实时速率 |

## 结论与理由

选择 A：`npcap` crate 通过 `LoadLibraryW` 动态绑定，未安装时所有加载函数返回错误而不是阻止进程启动；`TrafficService` 把 Npcap 不可用如实显示为 `last_error`。P5 反扫描与 P6 局域网捕获可直接复用 `NpcapLibrary`/`NpcapSession`，不复制三套动态加载代码。ETW 在后继阶段只作为事件源供 IDS/事件链订阅，不做流量字节累加。

当目标环境无法部署 Npcap、或需要在不安装驱动的情况下提供近似统计时，应重新评估是否提供明确的降级口径，但必须在界面标注数据来源和误差，且不得与 Npcap 数字混用。

## 修订缘由

空 —— 未修订。 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

## 相关功能代码

- 功能文档：[../features/流量统计/README.md](../features/流量统计/README.md)
- 核心文件：`crates/npcap/src/library.rs:NpcapLibrary`、`crates/npcap/src/session.rs:NpcapSession`、`crates/svc/src/traffic.rs:TrafficService`
