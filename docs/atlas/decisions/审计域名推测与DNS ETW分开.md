# 审计域名推测与DNS ETW分开

- 状态：已采纳
- 关联约束：INV-011
- 关联坑点：空

## 背景

审计页需要为连接显示域名，但正常连接只有远端 IP，没有握手内容；P2 同时要实现 DNS 查询历史页，数据源是 Windows DNS Client ETW。原 C# 版明确区分：审计域名来自系统 DNS 缓存快照推测，不是 DNS ETW 流。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：审计用 `DnsGetCacheDataTable` + `DnsQuery_W` 读取 DNS 客户端缓存并按 IP/TTL 推测域名；DNS 页用 ETW 完成事件独立记录查询历史 | 覆盖 Windows 普通 DNS 查询且不发包（可关闭回源）；不要求审计采集依赖 ETW 会话；与 DNS 历史互不阻塞 | 域名是推测，DoH/DoT 与缓存过期时为空；同一 IP 可能有多个候选 |
| B：审计直接用 DNS ETW 事件按 IP 关联 | 域名确定来自实际查询 | ETW 事件通常只有域名/状态没有响应 IP，无法稳定映射到具体连接；ETW 会话失败会拖累审计 |
| C：抓包解析 DNS 报文 | 可获取完整应答 | 需要内核驱动或 Npcap，不符合当前无驱动与低常驻内存约束 |

## 结论与理由

选择 A：域名标注为推测并在界面显示“推测”标记；`DomainIndex` 按地址与 TTL 维护候选，多个域名用 ` / ` 连接。审计设置里的“域名推测”总开关关闭时强制使用 `DNS_QUERY_NO_WIRE_QUERY`，不发起任何网络请求。DNS 页的 ETW 采集失败只影响 `collecting` 与错误提示，不影响审计轮询。

当 P7 IDS 或 P8 事件链需要把 DNS 查询与后续连接做确定性关联时，应重新评估是否结合进程/时间窗关联或引入额外数据源。

## 修订缘由

P7–P9 复核：`DnsService::add_query_observer` 允许 IDS/事件链只读订阅 DNS ETW 观察，审计域名推测仍使用系统 DNS 缓存快照，两路数据源继续分开。 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

## 相关功能代码

- 功能文档：[../features/审计与DNS记录/README.md](../features/审计与DNS记录/README.md)
- 核心文件：`crates/svc/src/records.rs:DomainIndex`、`crates/corelib/src/dnscache.rs:read_dns_cache_snapshot`、`crates/corelib/src/dns_etw.rs:DnsEtwMonitor`
