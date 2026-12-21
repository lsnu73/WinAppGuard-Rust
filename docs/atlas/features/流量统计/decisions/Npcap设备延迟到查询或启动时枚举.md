# Npcap设备延迟到查询或启动时枚举

- 状态：已采纳
- 关联约束：INV-013、INV-014
- 关联坑点：空 —— 无直接关联坑点。

## 背景

服务启动时无论流量统计是否暂停，`TrafficService::new` 都会调用 `npcap_info` 与 `list_devices_info` 枚举网卡；`NpcapLibrary::load` 会加载 `wpcap.dll` 及相关 DLL，导致空闲或暂停状态下也占用额外内存。流量页只在用户查看时查询 `query.traffic`，暂停启动时 `TrafficService::start` 会直接返回，不需要启动阶段的设备清单。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：构造时只保存空的设备列表与 `npcap_info` 快照，`TrafficService::start` 启动抓包时或 `query_at` 首次查询时再经 `list_devices_info` 枚举网卡并缓存 | 暂停/未查看流量页时不会加载 Npcap DLL，降低空闲常驻内存；界面首次查询仍能拿到完整设备列表 | 首次查询流量页会触发一次网卡枚举，状态条设备列表延迟到首次查询后可见 |
| B：启动构造时即枚举设备并加载 Npcap DLL | 设备列表启动即完整，`query` 无需再加载 | 流量暂停或长期不看流量页时仍常驻 Npcap DLL 与设备枚举内存 |

## 结论与理由

选择 A：流量设备清单只被流量页查询与抓包启动使用，延迟枚举可以避免服务空闲时加载 Npcap 动态库；`TrafficService::query_at` 在 `devices` 为空时自动补齐，抓包启动仍会按当前活动网卡选择设备。当状态栏或其它常驻能力需要在未查询流量页时展示网卡清单，或网卡热插拔需要主动推送时，应重新评估此决策。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../流量统计.md](../流量统计.md)
- 核心文件：`crates/svc/src/traffic.rs:TrafficService::new`、`crates/svc/src/traffic.rs:TrafficService::query_at`、`crates/svc/src/traffic.rs:list_devices_info`
