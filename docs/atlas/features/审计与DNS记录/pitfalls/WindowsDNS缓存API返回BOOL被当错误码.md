# Windows DNS 缓存查询 API 误用导致域名推测恒为空

- 影响范围：审计记录的域名推测、记录页域名列、`corelib::read_dns_cache_snapshot`。
- 复现条件：启用域名推测后服务扫描到新连接，调用 `crates/corelib/src/dnscache.rs:read_dns_cache_snapshot` 读取 Windows DNS 客户端缓存。

## 表象

记录页开启域名推测后，新连接记录的 `domain` 始终为空，列表域名列显示 `-`。本机 `Get-DnsClientCache` 能看到有效缓存项（含对应连接远端 IP 的 A/AAAA 记录），但快照返回空列表或缺少这些记录。

## 根因

连续踩中三个 Windows DNS API 语义问题：

1. `DnsGetCacheDataTable` 返回 BOOL，非零表示成功；原先把 `rc != 0` 当失败，成功时反而丢弃缓存表。
2. 改为固定 `DnsQuery_W(..., DNS_QUERY_NO_WIRE_QUERY)` 后仍然读不到记录：该标志只查调用进程本地缓存与 hosts 文件，不查 `DnsGetCacheDataTable` 枚举出的 DNS 客户端服务（Dnscache）缓存，对普通缓存域名返回 `9701`（DNS 记录不存在）。实测仅 hosts 条目与本进程刚查过的名字能命中。
3. 尝试 `DnsQueryEx` + `DNS_QUERY_REQUEST3.IsNetworkQueryRequired=false` 或标准选项 `0` 虽能读缓存，但对过期/缺失记录（如反向解析 `.arpa`、无点单标签名）仍会触发网络查询并阻塞，实测一次全量快照耗时 151 秒，且违背“只读缓存不发包”约束。

## 已采用的修复

`read_dns_cache_snapshot` 改为经 COM 查询 WMI 类 `MSFT_DnsClientCache`（即 `Get-DnsClientCache` 的底层接口，命名空间 `ROOT\StandardCimv2`）：请求 `SELECT Entry, Type, TimeToLive, Data FROM MSFT_DnsClientCache`，`IWbemServices::ExecQuery` 前调用 `CoSetProxyBlanket` 启用模拟，只保留 `Type` 为 A/AAAA 且 `TimeToLive>0`、`Data` 能解析为 IP 的记录。WMI 直接返回缓存中有效条目，无需再逐名 `DnsQuery`，不发包、不阻塞。`crates/svc/src/records/audit.rs:AuditInner::poll_scan` 仅在 `settings.domain_lookup` 为真时读取快照，关闭时返回空列表；域名推测仍只写入新 `connect` 记录，拦截事件不推测域名。

## 复发防护

`crates/corelib/src/dnscache.rs:read_dns_cache_snapshot` 仅走 `MSFT_DnsClientCache`，不得改回 `DnsQuery_W` / `DnsQueryEx` 逐名查询；`crates/corelib/src/dnscache.rs:snapshot_reads_windows_client_cache_entries` 断言实机快照包含 hosts 中的 `localhost/127.0.0.1` 且所有记录 TTL>0、地址合法；`crates/corelib/src/dnscache.rs:snapshot_does_not_block_on_network` 断言快照不因网络查询阻塞；`crates/svc/src/records/tests.rs:connection_diff_records_once_skips_loopback_and_guesses_domain` 覆盖域名推测写入，`crates/corelib/src/dns_etw.rs:status_format_matches_common_codes` 覆盖新增状态码映射。

## 修订缘由

首次修复只纠正了 `DnsGetCacheDataTable` 的 BOOL 判断并改用 `DNS_QUERY_NO_WIRE_QUERY`，实测域名为空复发；复核发现 `NO_WIRE_QUERY` 读不到 DNS 客户端服务缓存，而标准查询与 `IsNetworkQueryRequired=false` 都会在未命中时阻塞。改为 WMI `MSFT_DnsClientCache` 只读有效缓存项后，实机快照可读出 80 条记录（含 connect 记录对应 IP），耗时约 30ms。

## 相关功能代码

- 功能文档：[../审计与DNS记录.md](../审计与DNS记录.md)
- 触发位置：`crates/corelib/src/dnscache.rs:read_dns_cache_snapshot`、`crates/svc/src/records/audit.rs:AuditInner::poll_scan`
