# 隐性依赖与模块拓扑

## 模块

### ids  `crates/ids/`

- 职责：FlowCollector、beaconing/scan/lateral/DNS 滑动窗口规则、抑制匹配、ThreatFox CSV IOC 库。
- 对外暴露：`IdsAnalyzer`、`FlowObservation`、`DnsObservation`、`IdsFinding`、`ThreatFoxIocStore`、`IocMatch`。
- 关键依赖：`svc` → `ids` → `contracts` + `serde`；不依赖 `wfp`/`npcap`/线程。
- 隐性牵连：修改阈值/冷却/系统进程排除会影响告警噪声与自动封禁策略；修改 `IdsFinding`/DTO 字段映射会同时影响 ids_service.rs 与 UI/CLI；IOC CSV 解析兼容性影响 ThreatFox 数据加载；`ThreatFoxIocStore` 文件加载不保留原文且 `clear` 释放索引，修改加载/重载路径会影响 IDS 开关内存占用与阈值重过滤结果。
- 相关约束：[INV-021](../../invariants.md)
- 代码索引：见 [IDS检测.md](IDS检测.md)
- 易错点：见 [pitfalls/测试数据清理后IDS采集未恢复.md](pitfalls/测试数据清理后IDS采集未恢复.md)
- 决策依据：见 [decisions/检测模块默认关闭与轮询降级.md](../../decisions/检测模块默认关闭与轮询降级.md)、[decisions/ThreatFoxIOC流式加载且关闭后释放.md](decisions/ThreatFoxIOC流式加载且关闭后释放.md)
