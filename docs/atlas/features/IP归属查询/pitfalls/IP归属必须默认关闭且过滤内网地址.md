# IP归属必须默认关闭且过滤内网地址

- 影响范围：`crates/ui/src/ip_ownership.rs` 与 `crates/ui/src/ip_geo.rs` 的查询入口及所有展示远端 IP 的界面挂接点；默认开启或绕过过滤会把私网地址发往 `whois.cymru.com:43` 或 `ipwho.is:443`，泄露主机网络拓扑。
- 复现条件：新增 IP 展示入口直接调用查询而未走 `is_queryable`；或改动 `UiSettings`/`RawSettings` 默认值导致旧 `settings.json` 被判为已开启；或关闭功能后仍调用查询或详情弹窗。

## 表象

悬停连接页、IDS 告警或网络检测告警中的内网、回环或链路本地地址时产生外连请求，请求体含 `192.168.x.x` 等私网 IP；或用户未在设置页确认隐私提示就出现对 `whois.cymru.com:43` 或 `ipwho.is:443` 的连接；或关闭功能后点击远端 IP 仍发起查询。

## 根因

过滤逻辑散落在展示入口时容易漏接 `is_queryable`；`is_queryable` 若不先归一化 IPv4-mapped IPv6，映射形式的内网地址会绕过私网段判断；设置结构缺少 serde 默认值时旧配置文件会被误读为已开启；详情弹窗与悬停回调若各自维护开关判断会漏掉关闭守卫。

## 已采用的修复

- 查询入口统一由 `crates/ui/src/ip_ownership.rs:is_queryable` 过滤并本地返回 `LocalOnly`，不入队不出网；Cymru 的 `build_request` 只拼接公网 IP 字符串，每批最多 50 个；地理位置 `IpGeoService::lookup_or_enqueue` 复用同一 `canonical_key` 与 `is_queryable`。
- `crates/ui/src/app.rs:UiSettings` 的 `ip_ownership_enabled`/`ip_ownership_notice_shown` 默认 false，首次开启需在设置页确认隐私提示；关闭时 `ownership_tooltip`、`remote_ip_cell` 与 `ip_detail_modal` 直接返回或守卫不查询。
- `IpOwnershipService` 与 `IpGeoService` 各自使用后台 worker 与 2000 条有界缓存，连接与读取超时受控，不阻塞 UI；远端 IP 仅在悬停或点击详情时按需查询，不批量预取。
- 地图数据内嵌 `crates/ui/src/ip_geo/map_data.rs` 与 `crates/ui/assets/map_detail.bin`，`paint_map` 只读取内嵌数据，不发起瓦片或静态图请求。

## 复发防护

- 单测 `crates/ui/src/ip_ownership.rs:private_and_local_addresses_are_never_queryable` 覆盖私有、回环、链路本地、CGNAT、组播、保留地址与 IPv4-mapped IPv6 不可查询；`service_classifies_local_without_sending_and_caches_results` 与 `service_marks_local_addresses_without_sending_and_caches_public_results` 验证本地地址不入队。
- 请求格式与批量上限、两类缓存上限、设置旧文件默认 false 均有单测覆盖；`local_detection_is_consistent_with_privacy_filter` 校验地理位置服务使用同一过滤；INV-029 强制点引用 `is_queryable`、`build_request`、`ownership_tooltip`、`remote_ip_cell` 与 `ip_detail_modal`。

## 修订缘由

新增 ipwho.is 地理位置来源、详情弹窗与离线矢量地图后同步：外连主机增加 `ipwho.is:443`，展示入口改为悬停按需与点击弹窗，地图保持本地离线。

## 相关功能代码

- 功能文档：[../IP归属查询.md](../IP归属查询.md)
- 触发位置：`crates/ui/src/ip_ownership.rs:is_queryable`、`crates/ui/src/ip_ownership.rs:IpOwnershipService::lookup_or_enqueue`、`crates/ui/src/ip_geo.rs:IpGeoService::lookup_or_enqueue`、`crates/ui/src/app/format.rs:remote_ip_cell`、`crates/ui/src/app/pages/ip_detail.rs:ip_detail_modal`
