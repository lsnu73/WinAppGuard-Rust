# 隐性依赖与模块拓扑

## 模块

### 健康度与联网权限链路  `crates/svc/src/process.rs`、`crates/contracts/src/process.rs`、`crates/svc/src/module.rs`、`crates/ui/src/app/pages/health.rs`、`crates/ui/src/app/pages/profiles.rs`

- 职责：维护进程画像与健康统计，叠加各功能模块的运行时状态，并为联网权限页提供画像与权限聚合。
- 隐性牵连：`crates/contracts/src/process.rs` DTO、`crates/svc/src/process.rs:{health,query_profiles,query_network_permissions}`、`crates/svc/src/router.rs` 状态字段与 `crates/ui/src/app/pages/health.rs`、`crates/ui/src/app/pages/profiles.rs` 健康度/联网权限两页必须同步；`ProgramProfile.lolbin_rule` 序列化需兼容旧 JSON；`StatusPayload` 新字段只能追加并保持 serde 默认；新增 `ModuleState::Disabled/Idle` 需同步 `as_str`、UI 文案与服务端运行时状态钩子；任何实现了 `ServiceModule::runtime_status` 的功能模块修改状态语义时必须同步健康度页与测试。
- 相关约束：[INV-019](../../invariants.md)、[INV-021](../../invariants.md)、[INV-032](../../invariants.md)
- 代码索引：见 [健康度与程序画像.md](健康度与程序画像.md)、[../联网权限/联网权限.md](../联网权限/联网权限.md)
- 易错点：见 [../../pitfalls/模块健康只读宿主状态掩盖功能开关.md](../../pitfalls/模块健康只读宿主状态掩盖功能开关.md)
