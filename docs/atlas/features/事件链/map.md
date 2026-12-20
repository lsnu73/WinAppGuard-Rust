# 隐性依赖与模块拓扑

## 模块

### incidents  `crates/incidents/`

- 职责：有界 TelemetryBus、三条 Story IncidentEngine、裁决与 JSON/Markdown 导出。
- 对外暴露：`TelemetryBus`、`TelemetryEvent`、`IncidentEngine`、`IncidentEngineOptions`、`verdict_incident`、`export_incident_json`、`export_incident_markdown`。
- 关键依赖：`svc` → `incidents` → `contracts` + `serde`；不直接访问 SQLite。
- 隐性牵连：修改事件枚举/引擎 Story/上限会影响 incident_service.rs 消费、SQLite v2 写入与 UI 展示；`IncidentSettingsDto.enabled` 同时影响契约、服务 `IncidentService::tick` 门控与页面启用开关，新增字段需保持缺省 true 兼容旧配置；`command_line` 不得加入 DTO/持久化字段；裁决格式需与 UI 导出匹配。
- 相关约束：[INV-019](../../invariants.md)、[INV-011](../../invariants.md)
- 代码索引：见 [事件链.md](事件链.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/检测模块默认关闭与轮询降级.md](../../decisions/检测模块默认关闭与轮询降级.md)、[decisions/事件链功能开关默认开启.md](decisions/事件链功能开关默认开启.md)
