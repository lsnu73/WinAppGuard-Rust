# IP归属必须默认关闭且过滤内网地址

- 影响范围：`crates/ui/src/ip_ownership.rs` 的查询入口与所有展示远端 IP 的界面挂接点；默认开启或绕过过滤会把私网地址发往 `whois.cymru.com:43`，泄露主机网络拓扑。
- 复现条件：新增 IP 展示入口直接调用查询而未走 `is_queryable`；或改动 `UiSettings`/`RawSettings` 默认值导致旧 `settings.json` 被判为已开启；或关闭功能后仍调用查询。

## 表象

悬停连接页、IDS 告警或网络检测告警中的内网、回环或链路本地地址时产生外连请求，请求体含 `192.168.x.x` 等私网 IP；或用户未在设置页确认隐私提示就出现对 `whois.cymru.com:43` 的连接。

## 根因

过滤逻辑散落在展示入口时容易漏接 `is_queryable`；`is_queryable` 若不先归一化 IPv4-mapped IPv6，映射形式的内网地址会绕过私网段判断；设置结构缺少 serde 默认值时旧配置文件会被误读为已开启。

## 已采用的修复

- 查询入口统一由 `crates/ui/src/ip_ownership.rs:is_queryable` 过滤并本地返回 `LocalOnly`，不入队不出网；`build_request` 只拼接公网 IP 字符串，每批最多 50 个。
- `crates/ui/src/app.rs:UiSettings` 的 `ip_ownership_enabled`/`ip_ownership_notice_shown` 默认 false，首次开启需在设置页确认隐私提示；关闭时 `ownership_tooltip` 直接返回 None。
- `IpOwnershipService` 用后台 worker 与 2000 条有界缓存执行查询，连接 3 秒、读取 10 秒超时，不阻塞 UI。

## 复发防护

- 单测 `crates/ui/src/ip_ownership.rs:private_and_local_addresses_are_never_queryable` 覆盖私有、回环、链路本地、CGNAT、组播、保留地址与 IPv4-mapped IPv6 不可查询；`service_classifies_local_without_sending_and_caches_results` 验证本地地址不入队。
- 请求格式与批量上限、缓存上限、设置旧文件默认 false 均有单测覆盖；INV-029 强制点引用 `is_queryable`、`build_request` 与 `ownership_tooltip`。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../IP归属查询.md](../IP归属查询.md)
- 触发位置：`crates/ui/src/ip_ownership.rs:is_queryable`、`crates/ui/src/ip_ownership.rs:IpOwnershipService::lookup_or_enqueue`、`crates/ui/src/app/format.rs:ownership_tooltip`
