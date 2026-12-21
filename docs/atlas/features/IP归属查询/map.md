# 隐性依赖与模块拓扑

## 模块

### IP归属与地理位置链路  `crates/ui/src/ip_ownership.rs`、`crates/ui/src/ip_geo.rs`、`crates/ui/src/ip_geo/map.rs`、`crates/ui/src/ip_geo/detail.rs`、`crates/ui/src/app/format.rs`、`crates/ui/src/app/pages/ip_detail.rs`

- 职责：唯一外连归属与地理位置查询点及其隐私过滤、缓存、设置开关，以及详情弹窗与离线矢量地图绘制。
- 对外暴露：`IpOwnershipService::lookup_or_enqueue`、`IpGeoService::lookup_or_enqueue`、`ownership_tooltip`、`remote_ip_cell`、`ip_detail_modal`、`ip_detail_window`、`combined_ip_tooltip`、`detail_rows`、`map::paint_map`。
- 关键依赖：页面远端列 `remote_ip_cell` → `ownership_tooltip` → `IpOwnershipService` 与 `IpGeoService`；`ip_detail_modal`/`ip_detail_window` → `detail_rows` 与 `map::paint_map` → `detail_map` 读取内嵌 `map_detail.bin`；两个服务共用 `is_queryable`、`canonical_key` 与 `UiSettings.ip_ownership_enabled`；首次联网弹窗 `first_request_window` 也通过 `remote_ip_cell` 打开 `ip_detail_window`。
- 隐性牵连：新增任何归属、地理位置或地图入口必须先过 `is_queryable`、`UiSettings` 默认关闭与隐私确认；地图必须只读内嵌数据，不得引入瓦片或静态图请求；重新生成 `map_data.rs` 或 `map_detail.bin` 必须同步 `map.rs` 的投影与绘制假设、`detail.rs` 的二进制格式与对应单测；修改 `ownership_tooltip`、`remote_ip_cell` 或 `ip_detail` 状态字段会同时影响连接页、IDS、网络检测与首次联网弹窗；`ip_detail_from_first_request` 决定在主窗口 Modal 还是独立视口渲染，二者必须共用 `render_ip_detail_content`。
- 相关约束：[INV-029](../../invariants.md)
- 代码索引：见 [IP归属查询.md](IP归属查询.md)
- 易错点：见 [pitfalls/IP归属必须默认关闭且过滤内网地址.md](pitfalls/IP归属必须默认关闭且过滤内网地址.md)、[pitfalls/Cymru归属国家与IP实际位置不一致.md](pitfalls/Cymru归属国家与IP实际位置不一致.md)、[pitfalls/离线地图数据简化后小国边界消失.md](pitfalls/离线地图数据简化后小国边界消失.md)、[pitfalls/egui路径填充仅支持凸多边形.md](pitfalls/egui路径填充仅支持凸多边形.md)
- 决策依据：见 [decisions/IP归属默认关闭且仅发送公网IP.md](decisions/IP归属默认关闭且仅发送公网IP.md)、[decisions/地理位置改用ipwho.is并使用离线矢量地图.md](decisions/地理位置改用ipwho.is并使用离线矢量地图.md)
