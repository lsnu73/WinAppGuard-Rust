# 地理位置改用ipwho.is并使用离线矢量地图

- 状态：已采纳
- 关联约束：INV-029
- 关联坑点：[../pitfalls/Cymru归属国家与IP实际位置不一致.md](../pitfalls/Cymru归属国家与IP实际位置不一致.md)、[../pitfalls/离线地图数据简化后小国边界消失.md](../pitfalls/离线地图数据简化后小国边界消失.md)、[../pitfalls/egui路径填充仅支持凸多边形.md](../pitfalls/egui路径填充仅支持凸多边形.md)

## 背景

用户反馈 `whois.cymru.com` 返回的 IP 归属国家经常与浏览器实际查询位置不一致，例如注册在美国的地址实际接入新加坡。产品同时需要像参考界面一样可视化 IP 地理位置，但不能默认外连或向更多第三方泄露内网拓扑。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：UI 进程新增 `ip_geo.rs` 通过 WinHTTP 请求固定主机 `ipwho.is:443`，复用 `is_queryable` 与默认关闭开关；地图使用内嵌 Natural Earth 国家、省界与城市数据在 egui 本地绘制 | 免 Key 的 HTTPS 实际位置查询；与浏览器实测一致；地图零额外请求且离线可用；隐私边界仍只发送公网 IP | 地图只到国家、省界与城市级；ipwho.is 可用性与限流依赖第三方；需维护内嵌地图二进制数据 |
| B：改用 ip-api.com 免费接口 | 返回字段含中文地名与运营商 | 免费接口为明文 HTTP 且 HTTPS 需要 Key；可用性与限流不稳定 |
| C：接入天地图/高德/OSM/Carto 在线瓦片或静态图 | 街道级道路与中文地名，视觉最接近参考截图 | 商业地图需要 API Key；每次渲染把所查看坐标对应的瓦片发给地图商，需要扩大隐私披露与外连主机列表；国外瓦片国内可达性不稳定 |
| D：继续只用 Team Cymru WHOIS 的国家字段 | 不新增外连 | WHOIS 返回注册归属，无法修正实际接入地与用户反馈的误判 |

## 结论与理由

选择 A：位置准确性是用户反馈的首要问题，ipwho.is 在 HTTPS 下免 Key 且返回实际接入地、城市、经纬度、运营商与 ASN，同时继续用 Team Cymru 补充 AS 名称、BGP 前缀、注册局与分配日期。地图采用 Natural Earth 数据内嵌并由 `ear_clip` 与 egui Mesh 本地绘制，不请求瓦片或静态图，避免额外主机与坐标外发。查询入口继续复用 `is_queryable` 与默认关闭确认，并在悬停或点击详情时按需触发，不批量预取。

当地图需要道路、区县或街道级别且用户提供合规地图 Key 并接受查看坐标发给地图商时，应重新评估在线瓦片方案；当 ipwho.is 不可达、限流严格或需要换成其他地理位置提供方时，应重新评估数据源与固定主机列表；当需要把归属或地理位置能力复用到 CLI 或服务端时，应重新评估承载位置与协议边界。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../IP归属查询.md](../IP归属查询.md)
- 核心文件：`crates/ui/src/ip_geo.rs:IpGeoService`、`crates/ui/src/ip_geo.rs:parse_geo_response`、`crates/ui/src/ip_geo.rs:combined_ip_tooltip`、`crates/ui/src/ip_geo/map.rs:paint_map`、`crates/ui/src/ip_geo/map.rs:ear_clip`、`crates/ui/src/ip_geo/detail.rs:parse_detail_map`、`crates/ui/src/app/pages/ip_detail.rs:ip_detail_modal`
