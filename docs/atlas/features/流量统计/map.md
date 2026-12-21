# 隐性依赖与模块拓扑

## 模块

### traffic  `crates/traffic/`

- 职责：维护本地 TCP/UDP 端口归属表、程序/网卡流量聚合、实时速率与 10 分钟曲线、累计加载/导出。
- 对外暴露：`PortOwnerTable`、`PortOwner`、`resolve_endpoint`、`TrafficAggregator`、`TrafficRates`。
- 关键依赖：`svc` → `traffic` → `npcap` + `corelib` + `contracts`；不直接访问 SQLite 或启动线程。
- 隐性牵连：修改 `PortOwnerTable` 端口匹配/端口冲突规则会影响程序归属与 `unattributed`；修改 `TrafficAggregator` 桶数量/键格式会影响 10 分钟曲线、排序与持久化恢复；修改 DTO 字段需同步 `crates/contracts/src/traffic.rs`（含 `TrafficDeviceDto`）与 `crates/svc/src/traffic.rs`；修改网卡选择字段需同步 UI `traffic_adapter_select` 与 `TrafficConfigRequest`。
- 相关约束：[INV-013](../../invariants.md)、[INV-014](../../invariants.md)
- 代码索引：见 [流量统计.md](流量统计.md)
- 易错点：见 [pitfalls/Npcap设备flags常量与实机相反.md](pitfalls/Npcap设备flags常量与实机相反.md)、[pitfalls/采样后的PPS不能反推采样因子.md](pitfalls/采样后的PPS不能反推采样因子.md)、[pitfalls/抓包snaplen截断导致大包不计入速率.md](pitfalls/抓包snaplen截断导致大包不计入速率.md)
- 决策依据：见 [decisions/流量统计唯一口径使用Npcap.md](../../decisions/流量统计唯一口径使用Npcap.md)、[decisions/流量累计写入SQLite而曲线仅驻留内存.md](../../decisions/流量累计写入SQLite而曲线仅驻留内存.md)、[decisions/流量归属基于本地端口表.md](decisions/流量归属基于本地端口表.md)、[decisions/Npcap设备延迟到查询或启动时枚举.md](decisions/Npcap设备延迟到查询或启动时枚举.md)

### 高PPS采样链路  `crates/contracts/src/traffic.rs`、`crates/svc/src/traffic.rs`

- 职责：按采样前真实捕获 PPS 决策采样因子、放大字节并在界面标注估算。
- 隐性牵连：`crates/contracts/src/traffic.rs:TrafficStatusDto` 与 `crates/svc/src/traffic.rs` 的 `wire_packets/wire_pps/sample_factor` 必须同步；UI `traffic_page` 读取 `status.sampled`；修改 `observe_parsed` 字节缩放/包计数语义需同步流量聚合与测试。
- 相关约束：[INV-023](../../invariants.md)
- 代码索引：见 [流量统计.md](流量统计.md)
- 决策依据：见 [decisions/高PPS采样以估算为准并明确标注.md](decisions/高PPS采样以估算为准并明确标注.md)
