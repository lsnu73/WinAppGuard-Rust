# 流量累计写入SQLite而曲线仅驻留内存

- 状态：已采纳
- 关联约束：INV-013
- 关联坑点：空

## 背景

流量页需要按程序与网卡显示累计上传/下载，同时显示最近 5 分钟每秒曲线。累计值如果只放内存，服务重启或升级后归零；曲线如果每秒落盘会产生大量小写入并需要清理策略。P2 已建立 SQLite 历史库。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：程序/网卡累计写入 `winappguard.db` 的 `traffic_programs`/`traffic_adapters` 表，每 5 秒及停止时保存；300 个 1 秒桶曲线只存在 `TrafficAggregator` 内存，服务重启或清空时重置 | 重启后累计可恢复；曲线零磁盘写入；内存占用固定 300 点；清空语义清晰 | 重启后曲线从空开始；保存频率内崩溃可能丢最后几秒累计 |
| B：累计与曲线全部写入 SQLite | 重启后曲线也能保留 | 每秒写入与裁剪复杂；历史曲线需求未定义；数据库增长与 IO 抖动 |
| C：累计与曲线全部只放内存 | 实现最简单 | 服务重启/升级后累计归零，不满足跨重启保留目标 |

## 结论与理由

选择 A：累计值是用户关心的长期数字，放入 P2 的 SQLite 历史库并用事务覆盖保存；曲线是实时观测，保留 300 秒内存环即可，重启后重新累积。traffic-settings.json 保存 `started_unix_ms`、暂停与设备选择，清空时重置起点并清除两张累计表。

当需要历史流量报表、按天归档曲线或 P8 事件链引用流量基线时，应重新评估是否新增按时间分桶的持久化表与裁剪策略。

## 修订缘由

P7–P9 复核：schema v2 保留流量累计表与清空语义；进程/流轮询不为流量统计累加字节，口径仍为 Npcap。 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

## 相关功能代码

- 功能文档：[../features/流量统计/README.md](../features/流量统计/README.md)
- 核心文件：`crates/traffic/src/aggregator.rs:TrafficAggregator::series`、`crates/history/src/lib.rs:HistoryDb::save_traffic_programs`、`crates/svc/src/traffic.rs:TrafficService::persist_now`
