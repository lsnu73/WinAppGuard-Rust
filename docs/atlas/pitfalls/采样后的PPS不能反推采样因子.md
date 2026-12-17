# 采样后的PPS不能反推采样因子

- 影响范围：`crates/svc/src/traffic.rs` 高 PPS 采样决策与 `TrafficStatusDto.pps/sampled`、UI 流量页标注。
- 复现条件：实现高 PPS 采样时用聚合器已采样后的包计数计算 PPS，再据此选择下一次采样因子（factor > 1 时仅解析 1/factor 的包）。

## 表象

一旦 PPS 超过 20 万启用 1/4 采样，若 PPS 取自已解析包数，下一轮 PPS 会降到约 5 万以下，于是立刻关闭采样；随后又超过阈值，再次启用，形成周期性振荡、统计值忽精确忽估算且 UI 标注闪烁。

## 根因

采样丢了 3/4 的包后再统计 PPS 得到的是“已解析包速率”而非真实捕获速率；用被采样后的观测值反馈控制采样因子是错误的反馈环。

## 已采用的修复

`crates/svc/src/traffic.rs` 在采样判断前对每个 `next_packet` 递增 `AtomicU64 wire_packets`；维护线程按两次 tick 的增量/时间间隔计算真实捕获 `wire_pps`（约 1 秒时直接用增量），`query_at` 优先使用 `wire_pps` 作为状态 PPS，`sample_factor_for_pps` 以 `wire_pps` 决策；采样时命中包字节乘 factor、包计数不放大（对齐旧版），停止/清空/启动复位采样计数与因子。

## 复发防护

`crates/svc/src/traffic.rs` 单测覆盖阈值边界（200000→1、200001→2、400001→4、800001→8、1600001→16）、时间增量换算、采样状态/字节放大/回退阈值/清空复位；界面 JSON 夹具验证 `sampled` serde 默认值。遵循 [INV-023](../invariants.md)。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../features/流量统计/README.md](../features/流量统计/README.md)
- 触发位置：`crates/svc/src/traffic.rs:sample_factor_for_pps`、`crates/svc/src/traffic.rs:TrafficService::query_at`
