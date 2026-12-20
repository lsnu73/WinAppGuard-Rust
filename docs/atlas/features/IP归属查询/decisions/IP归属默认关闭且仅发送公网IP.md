# IP归属默认关闭且仅发送公网IP

- 状态：已采纳
- 关联约束：INV-029
- 关联坑点：[../pitfalls/IP归属必须默认关闭且过滤内网地址.md](../pitfalls/IP归属必须默认关闭且过滤内网地址.md)

## 背景

原 C# 6.0 提供 Team Cymru WHOIS 的 IP 归属 tooltip。用户选择默认关闭、由用户显式开启，并明确隐私要求：开启后会把公网 IP 发送到第三方，私有、回环、链路本地地址绝不发送。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：查询只存在于 UI 进程的 `crates/ui/src/ip_ownership.rs` 与 `crates/ui/src/ip_geo.rs`，不进入服务端命令与协议；`UiSettings` 默认 `ip_ownership_enabled=false`，首次开启需在设置页确认隐私提示；固定连接 `whois.cymru.com:43` 与 `ipwho.is:443`，请求体只含公网 IP 字符串，Cymru 每批最多 50 个；后台 worker 加有界缓存，地图数据内嵌并由本地绘制 | 默认零额外网络流量；隐私过滤收敛在 `is_queryable`；不扩大服务端外连面与协议；地图不产生额外请求 | 仅悬停或点击详情时按需查询不预取；结果依赖第三方，不可达只显示 Failed；新增展示入口必须复用过滤；地图仅到省界与城市级别 |
| B：服务端统一查询并走 IPC 复用给界面与 CLI | 缓存可跨界面共享；后续 CLI 可复用 | 需扩展协议与命令权限，服务端新增外连面与配置，攻击面变大 |
| C：默认开启并随悬停自动查询 | 用户无需设置 | 违背隐私要求，安装后默认向第三方发送公网 IP |
| D：接入在线地图瓦片或静态图 | 街道级细节更丰富 | 需要地图 Key 或依赖国外瓦片可达性；会把查看位置发给地图商，扩大隐私与外连面 |

## 结论与理由

选择 A：归属与地理位置查询是展示性附加信息，放在 UI 进程内可把外连面与隐私过滤收敛到 `is_queryable` 一个入口，默认关闭保证零额外流量。`is_queryable` 先过滤回环、未指定、广播、多播、保留段、10/8、172.16/12、192.168/16、169.254/16、100.64/10、0/8、224/4、fe80::/9、fc00::/7、ff00::/8 与 IPv4-mapped IPv6，本机地址本地返回 `LocalOnly` 不入队不出网；两个服务各自使用 2000 条容量、24 小时 TTL、失败 120 秒重试的缓存，避免阻塞 UI；关闭功能时 `ownership_tooltip`、`remote_ip_cell` 与 `ip_detail_modal` 均不调用查询；离线矢量地图只读取内嵌 Natural Earth 数据，不发起任何地图请求。

当需要新增其他外部情报源、引入在线地图瓦片、需要批量预取或持久化归属缓存、或要把归属与地理位置能力提供给 CLI/服务端时，应重新评估承载位置与隐私边界。

## 修订缘由

新增 ipwho.is 地理来源、详情弹窗与离线矢量地图后修订：固定主机扩展为 `whois.cymru.com:43` 与 `ipwho.is:443`，地图保持本地离线；默认关闭与仅发送公网 IP 约束保持不变。

## 相关功能代码

- 功能文档：[../IP归属查询.md](../IP归属查询.md)
- 核心文件：`crates/ui/src/ip_ownership.rs:is_queryable`、`crates/ui/src/ip_ownership.rs:build_request`、`crates/ui/src/ip_ownership.rs:IpOwnershipService`、`crates/ui/src/ip_geo.rs:IpGeoService`、`crates/ui/src/ip_geo.rs:combined_ip_tooltip`、`crates/ui/src/app.rs:UiSettings`、`crates/ui/src/app/format.rs:remote_ip_cell`、`crates/ui/src/app/pages/ip_detail.rs:ip_detail_modal`
