# IP 归属与地理位置查询（Team Cymru WHOIS + ipwho.is）

- 最后校验：2026-12-27（@ `master`）
- 状态：已上线（界面独立功能，默认关闭，显式开启）

## 1. 业务需求

- 使用角色：本机桌面用户。
- 使用场景：在设置页显式开启「IP 地理位置与归属查询」并在气泡确认中同意隐私提示后，悬停连接页、IDS 告警或网络检测告警的远端 IP 查看合并归属与地理位置；点击远端 IP 打开详情弹窗，查看「基础信息」六项和「地理位置」离线矢量地图，地图支持滚轮缩放、拖拽平移和双击复位；主窗口变小时详情弹窗尺寸随视口收缩并保持滚动区域可用。
- 解决的问题：WHOIS 返回的注册国家常与 IP 实际接入地不一致，导致提示误判；在线地图瓦片需要 Key 且会把查看位置发给第三方，离线矢量地图在零额外请求下可视化位置。
- 成功标准：默认关闭时零网络流量；只有公网 IP 且确认开启后才发往固定 `whois.cymru.com:43` 与 `ipwho.is:443`；私有、回环、链路本地、CGNAT、组播与保留地址本地判定 `LocalOnly` 且不出网；地图与详情数据全部本地内嵌绘制；后台查询不阻塞 UI，失败显示 Failed 或占位不影响主功能。

## 2. 入口与调用链

- 设置：`crates/ui/src/app.rs:UiSettings` 保留 `ip_ownership_enabled` 与 `ip_ownership_notice_shown`，serde 默认 false；`crates/ui/src/app/pages/settings.rs:settings_page` 复选框首次开启时设置 `ip_ownership_confirm`，通过 `design::confirm_popup_open` 在复选框下方弹出气泡展示 `ip_privacy_notice`，确认后才保存开启，取消或点击外部关闭恢复未勾选；关闭时 `ownership_tooltip`、`remote_ip_cell` 与 `ip_detail_modal` 均不调用查询。
- Cymru 归属查询：`crates/ui/src/ip_ownership.rs:is_queryable` 过滤非公网地址并折叠 IPv4-mapped IPv6；`build_request` 生成 `begin/verbose/IP.../end`；`parse_response` 按 7 列解析并处理 NA、表头与注释；`IpOwnershipService` 维护 2000 条容量、24 小时 TTL、失败 120 秒重试缓存与后台 worker，每批最多 50 个 IP，连接 3 秒、读取 10 秒超时。
- 地理位置查询：`crates/ui/src/ip_geo.rs:build_geo_url` 生成 `https://ipwho.is/{ip}`；`https_get` 通过 windows-sys WinHTTP 发起 HTTPS GET，连接与解析 3 秒、发送 5 秒、接收 10 秒超时；`parse_geo_response` 校验 `success` 与经纬度范围并解析国家、城市、运营商、ASN、经纬度；`IpGeoService` 使用同样的 2000 条有界缓存与 24 小时 TTL、失败 120 秒重试，后台单线程顺序请求单个公网 IP。
- 提示展示：`crates/ui/src/app/format.rs:remote_ip_cell` 仅在悬停时触发 `ownership_tooltip`，后者经 `is_queryable` 分别查询 `IpOwnershipService` 与 `IpGeoService`，再由 `crates/ui/src/ip_geo.rs:combined_ip_tooltip` 合并文本；地理位置为 Known 时优先显示 ipwho.is 位置且不再显示 Cymru 的注册国家，Cymru 继续补充 AS 名称、BGP 网段、注册局与分配日期。
- 详情弹窗：点击远端 IP 后页面写入 `ip_detail`，`crates/ui/src/app/pages/ip_detail.rs:ip_detail_modal` 在主页以 Modal 打开，首次联网拦截弹窗点击公网远端 IP 时设置 `ip_detail_from_first_request=true` 并改由 `ip_detail_window` 在独立视口 `wag_ip_detail_window` 打开；`ip_detail_layout(viewport_width, viewport_height)` 按当前视口计算弹窗宽度 `(w-48).clamp(360,760)` 与滚动高度 `(h-190).clamp(180,560)`，主窗口缩放后每帧重新计算，避免弹窗上下超出窗口被裁切；两者共用 `render_ip_detail_content`，读取缓存或入队后由 `detail_rows` 生成 IP 地址、地理位置、ASN、运营商、经纬度、广播 IP 六项；`map::paint_map` 绘制国家、省界、城市与定位标记；滚轮缩放、拖拽平移、双击复位通过 `zoom_viewport` 与 `pan_viewport` 更新 `ip_map_view`，关闭弹窗清空视图状态。
- 关键分支：本地地址直接返回 `LocalOnly` 且不入队；命中缓存直接返回；未命中入队并返回 None，界面显示「查询中…」；ipwho.is 失败返回 `Failed(detail)` 并缓存 120 秒；geolocation 失败时 tooltip 仍展示 Cymru 归属，地图显示失败占位。
- 关键数据转换点：`crates/ui/src/ip_ownership.rs:canonical_key` 规范化 IP；`crates/ui/src/ip_geo.rs:parse_geo_response` 解析响应；`detail_rows` 与 `combined_ip_tooltip` 合并两类来源；`format_coordinates` 按经度、纬度顺序保留 6 位小数；`broadcast_address` 由 IPv4 BGP 前缀推导广播地址；`crates/ui/src/ip_geo/detail.rs:parse_detail_map` 解析内嵌详细地图数据。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/ui/src/ip_ownership.rs` | Cymru 归属查询、缓存与隐私过滤 | `is_queryable`、`canonical_key`、`build_request`、`parse_response`、`IpOwnershipService`、`OwnershipInfo` | 固定 `whois.cymru.com:43`；唯一公网地址过滤入口 |
| `crates/ui/src/ip_geo.rs` | ipwho.is 地理位置查询、格式化与合并展示 | `build_geo_url`、`parse_geo_response`、`IpGeoService`、`GeoInfo`、`format_geo_location`、`format_coordinates`、`broadcast_address`、`detail_rows`、`combined_ip_tooltip` | 固定 `ipwho.is:443`；复用 `is_queryable` 与 `canonical_key` |
| `crates/ui/src/ip_geo/map.rs` | 离线矢量地图视窗、交互、绘制与三角剖分 | `choose_viewport`、`zoom_viewport`、`pan_viewport`、`should_show_city`、`should_show_admin1`、`ear_clip`、`paint_map` | 只读内嵌数据，不发起网络请求 |
| `crates/ui/src/ip_geo/detail.rs` | 省界与城市二进制数据解析 | `parse_detail_map`、`detail_map`、`DetailRing`、`DetailCity` | `include_bytes!` 内嵌 `crates/ui/assets/map_detail.bin`，惰性解析 |
| `crates/ui/src/ip_geo/map_data.rs` | 国家级离线地图数据 | `COUNTRIES`、`COUNTRY_NAMES`、`MapCountry` | 由 Natural Earth 1:50m 国界数据简化生成 |
| `crates/ui/assets/map_detail.bin` | 省界与城市二进制数据 | — | 由 Natural Earth 1:10m 一级行政区边界简化与主要城市点位生成，约 910KB |
| `crates/ui/src/app/pages/ip_detail.rs` | 详情弹窗、信息卡片与地图交互 | `ip_detail_modal`、`ip_detail_window`、`ip_detail_layout`、`render_ip_detail_content`、`render_basic_info`、`render_location_map`、`info_cell`、`marker_label` | 依赖 `detail_rows`、`map::paint_map` 与 `WagApp.ip_map_view`；按视口计算弹窗尺寸并限制滚动高度；首次联网弹窗使用独立视口 |
| `crates/ui/src/app/format.rs` | 远端 IP 提示与点击入口 | `ownership_tooltip`、`remote_ip_cell` | 悬停按需查询，点击写入 `open_detail` |
| `crates/ui/src/app.rs` | 应用状态、设置字段与弹窗挂接 | `WagApp`、`UiSettings`、`ip_geo`、`ip_detail`、`ip_detail_from_first_request`、`ip_map_view`、`ip_detail_modal`、`ip_detail_window` | 默认关闭；确认后保存；首次联网弹窗打开详情走独立视口 |
| `crates/ui/src/app/pages/settings.rs` | 设置页开关与隐私确认 | `settings_page`、`ip_ownership_confirm` | 勾选开关时用气泡确认展示隐私提示，确认后才开启 |
| `crates/ui/src/app/labels.rs` | 隐私提示文案 | `ip_privacy_notice` | 气泡确认正文，列出固定主机与默认关闭说明 |
| `crates/ui/src/app/pages/connections.rs` | 连接页远端 IP 入口 | `connections_page`、`remote_ip_cell` | 打开详情弹窗 |
| `crates/ui/src/app/pages/ids.rs` | IDS 告警远端 IP 入口 | `ids_page`、`remote_ip_cell` | 打开详情弹窗 |
| `crates/ui/src/app/pages/network_detection.rs` | 网络检测告警远端 IP 入口 | `network_detection_page`、`remote_ip_cell` | 打开详情弹窗 |
| `crates/ui/src/app/pages/mod.rs` | 页面模块声明 | `mod ip_detail` | — |
| `crates/ui/src/main.rs` | 模块声明 | `mod ip_ownership`、`mod ip_geo` | — |
| `crates/ui/Cargo.toml` | WinHTTP 依赖特性 | `Win32_Networking_WinHttp` | 不引入第三方 HTTP/WHOIS 库 |

## 4. 数据流 / 关键流程

1. 设置页默认关闭；勾选开关时在控件下方弹出气泡隐私提示，确认后写入 `settings.json`，取消、点击外部或再次点击开关恢复未勾选。
2. 悬停远端 IP → `remote_ip_cell` 的 hover 回调调用 `ownership_tooltip` → `canonical_key` 解析并 `is_queryable` 过滤；本地地址直接返回 `LocalOnly`，公网地址先查两个服务的缓存，未命中则分别入队。
3. 后台 Cymru worker 批量连接 `whois.cymru.com:43` 写入 `IpOwnershipService` 缓存；后台地理位置 worker 通过 WinHTTP 逐个请求 `https://ipwho.is/{ip}` 写入 `IpGeoService` 缓存；结果在下一帧重绘后更新提示。
4. 点击远端 IP → 页面记录 `ip_detail` → `ip_detail_modal` 按当前视口调用 `ip_detail_layout` 计算宽度与滚动高度，读取缓存或补查后用 `detail_rows` 渲染六项基础信息，并用 `map::paint_map` 渲染离线地图；窗口缩小后弹窗尺寸随之收缩，内容在弹窗滚动区内滚动。
5. 地图交互：滚轮经 `zoom_viewport` 缩放并限制纬度跨度，拖拽经 `pan_viewport` 平移并归一化经度，双击重新调用 `choose_viewport` 复位；关闭弹窗清空 `ip_map_view`。
6. ipwho.is 返回 `success=false`、缺少经纬度或超出范围时得到 `Failed(detail)`；HTTP 非 200、超时或响应过大同样转为 `Failed`，不阻塞界面。

## 5. 对外接口

- 设置持久化：`%LOCALAPPDATA%\WinAppGuard\settings.json` 中 `ip_ownership_enabled` 与 `ip_ownership_notice_shown` 两个布尔字段，schema 1，旧文件 serde 默认 false。
- 第三方服务：见 [interfaces.md](../../interfaces.md)；固定连接 `whois.cymru.com:43` 与 `ipwho.is:443`，请求只含公网 IP 字符串。
- 本地资源：`crates/ui/src/ip_geo/map_data.rs` 与 `crates/ui/assets/map_detail.bin` 编译期内嵌，运行时不下载地图或国家数据。
- 单测：隐私地址分类、Cymru 请求格式/批量上限/响应解析、ipwho.is URL/JSON 解析/失败分支、经纬度与 ASN 格式化、广播地址推导、详情六项与合并 tooltip、本地地址不入队、两类缓存上限与 IPv6 规范化、离线地图视窗/缩放/平移/城市与省界阈值/耳切三角剖分/详细数据解析与覆盖度、设置旧文件默认 false 与往返。

## 6. 配置与依赖

- 网络依赖：Cymru 使用标准库 TCP；地理位置使用 windows-sys 的 `Win32_Networking_WinHttp`，不引入第三方 HTTP/WHOIS crate；不新增服务端命令、状态文件或监听端口。
- 常量位置：Cymru 超时与缓存常量在 `crates/ui/src/ip_ownership.rs`；地理查询与地图阈值在 `crates/ui/src/ip_geo.rs` 与 `crates/ui/src/ip_geo/map.rs`。
- 地图数据：国家边界与中文名来自 Natural Earth 1:50m 国界数据，省界与城市来自 Natural Earth 1:10m 一级行政区与城市数据，均为本地生成后内嵌。

## 7. 已知限制与注意事项

- 两个外部来源都依赖第三方服务：ipwho.is 返回实际接入地但可用性与限流不受本程序控制，Team Cymru 返回注册归属信息，服务不可达或响应异常只显示 Failed。
- 仅在开启后由悬停或点击触发的远端 IP 查询，不批量预取整页地址，也不发送私网地址；失败结果缓存 120 秒后才会重试。
- 离线地图只到国家、一级行政区与城市层面，不含道路、街道与建筑；纬度跨度限制在 0.15° 到 60°，中心纬度限制在 ±85°，跨度大于 45° 时隐藏省界，城市按等级与视窗缩进显示并做标签避让。
- 两个后台线程随 UI 进程存活；关闭功能只停止新请求，不清除已缓存结果，不产生网络流量。
- 详情弹窗在主窗口可用区域小于 `760×680` 时按 `ip_detail_layout` 收缩宽度与滚动高度；窗口极窄时宽度下限 360，滚动高度下限 180，内容仍可滚动查看。
- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-029](../../invariants.md) —— IP 归属与地理位置查询默认关闭、必须显式确认开启；只允许固定主机发送公网 IP，本地地址不出网，地图必须本地离线绘制。
- [INV-008](../../invariants.md) —— 设置开启属于本地 UI 偏好，不改变控制面写权限边界。

## 9. 设计理由

- [IP归属默认关闭且仅发送公网IP](decisions/IP归属默认关闭且仅发送公网IP.md) —— 用户选择默认关闭显式开启，查询保留在 UI 进程并收敛外连面与隐私过滤。
- [地理位置改用ipwho.is并使用离线矢量地图](decisions/地理位置改用ipwho.is并使用离线矢量地图.md) —— WHOIS 注册地不等于实际接入地，改用 ipwho.is 获取位置并用内嵌离线矢量地图避免 Key 与坐标外发。

## 10. 已知坑点

- [IP归属必须默认关闭且过滤内网地址](pitfalls/IP归属必须默认关闭且过滤内网地址.md) —— 任何新增展示或查询入口不得绕过 `is_queryable`、默认关闭与开启确认。
- [Cymru归属国家与IP实际位置不一致](pitfalls/Cymru归属国家与IP实际位置不一致.md) —— WHOIS 注册国家可能与真实接入地冲突，地理位置必须优先 ipwho.is。
- [离线地图数据简化后小国边界消失](pitfalls/离线地图数据简化后小国边界消失.md) —— 闭环简化后不足 3 个唯一点会被丢弃，生成地图数据时必须回退原环并校验。
- [egui路径填充仅支持凸多边形](pitfalls/egui路径填充仅支持凸多边形.md) —— 凹多边形不能用 egui 路径直接填充，必须先用耳切法三角化再绘制 Mesh。
