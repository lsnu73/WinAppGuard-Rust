# 审计域名推测与DNS ETW分开

- 状态：已采纳
- 关联约束：INV-011
- 关联坑点：[WindowsDNS缓存API返回BOOL被当错误码](../pitfalls/WindowsDNS缓存API返回BOOL被当错误码.md)

## 背景

审计页需要为连接显示域名，但正常连接只有远端 IP，没有握手内容；P2 同时要实现 DNS 查询历史页，数据源是 Windows DNS Client ETW。原 C# 版明确区分：审计域名来自系统 DNS 缓存快照推测，不是 DNS ETW 流。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：审计经 WMI `MSFT_DnsClientCache` 只读 DNS 客户端缓存有效记录并按 IP/TTL 推测域名；DNS 页用 ETW 完成事件独立记录查询历史 | 覆盖 Windows 普通 DNS 查询且始终不发包、不阻塞；不要求审计采集依赖 ETW 会话；与 DNS 历史互不阻塞 | 域名是推测，DoH/DoT 与缓存过期时为空；同一 IP 可能有多个候选 |
| B：审计直接用 DNS ETW 事件按 IP 关联 | 域名确定来自实际查询 | ETW 事件通常只有域名/状态没有响应 IP，无法稳定映射到具体连接；ETW 会话失败会拖累审计 |
| C：抓包解析 DNS 报文 | 可获取完整应答 | 需要内核驱动或 Npcap，不符合当前无驱动与低常驻内存约束 |

## 结论与理由

选择 A：域名标注为推测并在界面显示“推测”标记；`DomainIndex` 按地址与 TTL 维护候选，多个域名用 ` / ` 连接。`read_dns_cache_snapshot` 经 COM 查询 WMI 类 `MSFT_DnsClientCache`（`Get-DnsClientCache` 的底层接口），只保留 TTL>0 的 A/AAAA 记录，始终不发包、不阻塞审计轮询。审计设置里的“域名推测”总开关关闭时跳过快照读取，新连接域名保持为空。DNS 页的 ETW 采集失败只影响 `collecting` 与错误提示，不影响审计轮询；DNS 页的“DNS 采集”开关关闭时 `DnsService` 丢弃 ETW 记录写入。

当 P7 IDS 或 P8 事件链需要把 DNS 查询与后续连接做确定性关联时，应重新评估是否结合进程/时间窗关联或引入额外数据源。

## 修订缘由

P7–P9 复核：`DnsService::add_query_observer` 允许 IDS/事件链只读订阅 DNS ETW 观察，审计域名推测仍使用系统 DNS 缓存快照，两路数据源继续分开。域名推测恒为空历经三次修正：最初把 `DnsGetCacheDataTable` 的 BOOL 成功值当失败；改为 `DNS_QUERY_NO_WIRE_QUERY` 后实测只查调用进程本地缓存，读不到 DNS 客户端服务缓存；`DnsQueryEx` 的 `IsNetworkQueryRequired=false` 与标准选项仍在未命中时回源阻塞（全量快照实测 151 秒）。最终改走 WMI `MSFT_DnsClientCache` 只读有效缓存项，关闭开关时跳过快照，并新增 DNS 页采集开关控制 DNS 历史写入。

## 相关功能代码

- 功能文档：[../审计与DNS记录.md](../审计与DNS记录.md)
- 核心文件：`crates/svc/src/records/settings.rs:DomainIndex`、`crates/corelib/src/dnscache.rs:read_dns_cache_snapshot`、`crates/corelib/src/dns_etw.rs:DnsEtwMonitor`
