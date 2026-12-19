# Windows DNS 缓存 API 返回 BOOL 被当错误码导致域名推测恒为空

- 影响范围：审计记录的域名推测、记录页域名列、`corelib::read_dns_cache_snapshot`。
- 复现条件：启用域名推测后服务扫描到新连接，调用 `read_dns_cache_snapshot` 读取 Windows DNS 客户端缓存。

## 表象

记录页开启域名推测后，新连接记录的 `domain` 始终为空，列表域名列显示 `-`；原始代码中 `read_dns_cache_snapshot` 实测总是返回空列表。

## 根因

`DnsGetCacheDataTable` 返回 BOOL，非零表示成功；`crates/corelib/src/dnscache.rs:read_dns_cache_snapshot` 原先把 `rc != 0` 当作失败返回空列表，成功时必然丢弃缓存表。修复后还发现 `allow_resolver_query=true` 时对每个缓存名调用 `DnsQuery_W(..., 0)` 会触发网络回源，实测阻塞约 48 秒。

## 已采用的修复

`read_dns_cache_snapshot` 改为按 BOOL 语义判断 `ok == 0` 失败，并固定使用 `DNS_QUERY_NO_WIRE_QUERY` 只读缓存不发包；`crates/svc/src/records/audit.rs` 的 `AuditInner::poll_scan` 仅在 `settings.domain_lookup` 为真时读取快照，关闭时返回空列表；域名推测仍只写入新 `connect` 记录，拦截事件不推测域名。

## 复发防护

`crates/corelib/src/dnscache.rs:read_dns_cache_snapshot` 保留 BOOL 成功判断与仅缓存查询选项；`crates/corelib/src/dnscache.rs:snapshot_without_wire_query_does_not_panic` 覆盖实机调用路径；`crates/svc/src/records/tests.rs:connection_diff_records_once_skips_loopback_and_guesses_domain` 覆盖域名推测写入，`crates/corelib/src/dns_etw.rs:status_format_matches_common_codes` 覆盖新增状态码映射。

## 修订缘由

空 —— 未修订。修复回退或防护失效时在此写明。

## 相关功能代码

- 功能文档：[../审计与DNS记录.md](../审计与DNS记录.md)
- 触发位置：`crates/corelib/src/dnscache.rs:read_dns_cache_snapshot`、`crates/svc/src/records/audit.rs:AuditInner::poll_scan`
