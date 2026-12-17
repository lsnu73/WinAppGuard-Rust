# 隐性依赖与模块拓扑

## 模块

### 健康度与程序画像链路  `crates/svc/src/process.rs`、`crates/contracts/src/process.rs`、`crates/ui/src/app.rs`

- 职责：健康度与程序画像的 DTO、服务查询、路由状态字段与界面两页联动。
- 隐性牵连：`crates/contracts/src/process.rs` DTO、`crates/svc/src/process.rs:{health,query_profiles}`、`crates/svc/src/router.rs` 状态字段与 `crates/ui/src/app.rs` 两页必须同步；`ProgramProfile.lolbin_rule` 序列化需兼容旧 JSON；`StatusPayload` 新字段只能追加并保持 serde 默认。
- 相关约束：[INV-019](../../invariants.md)、[INV-021](../../invariants.md)
- 代码索引：见 [README.md](README.md)
