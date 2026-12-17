# 高PPS采样以估算为准并明确标注

- 状态：已采纳
- 关联约束：INV-023
- 关联坑点：空

## 背景

Npcap 在高包速率下逐包解析/聚合会占用大量 CPU 并增加丢包风险；旧 C# 4.1/6.5 在 PPS 超过 20 万时动态启用 1/2、1/4、1/8、1/16 采样，放大字节数并在界面明确标注“采样估算”，避免把估算值当精确值展示。Rust 此前只统计丢包未实现采样。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：用抓包前 `wire_packets` 每秒增量计算真实捕获 PPS（不因采样后计数下降而振荡），按 200k PPS 阈值选 factor 2/4/8/16；采样跳过部分包仅解析 1/factor，命中包字节数乘 factor，状态 `sampled=true` 并由界面警示 + `PPS ~` 标注；回落阈值自动关闭采样，清空/停止复位 | CPU 峰值受控且采样决策稳定；界面如实说明估算语义；无高 PPS 时结果保持精确 | 采样期间包计数不放大（与旧版一致），字节为估算值；多网卡共享一个采样因子 |

## 结论与理由

选择 A：采样决策必须基于采样前的捕获速率，否则用采样后 PPS 会立刻跌到阈值以下导致来回开关。实现共享 `AtomicU32 sample_factor`、`AtomicU64 wire_packets`，维护线程每秒更新 `wire_pps` 与 factor，日志记录 `WAG-TRAFFIC-015/016`，UI 读取 `TrafficStatusDto.sampled` 并显示警示；`clear/stop/start` 复位采样与精确状态。

当网卡数量/速率模型变化或需要每网卡独立采样/更大规模多队列抓包时，应重新评估采样实现与阈值。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../features/流量统计/README.md](../features/流量统计/README.md)
- 核心文件：`crates/svc/src/traffic.rs:sample_factor_for_pps`、`crates/svc/src/traffic.rs:TrafficService::query_at`、`crates/contracts/src/traffic.rs:TrafficStatusDto`、`crates/ui/src/app.rs:traffic_page`
