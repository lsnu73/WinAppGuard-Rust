# 隐性依赖与模块拓扑

## 模块

### IP归属链路  `crates/ui/src/ip_ownership.rs`、`crates/ui/src/app/format.rs`、`crates/ui/src/app/pages/settings.rs`

- 职责：唯一外连归属查询点及其隐私过滤、缓存与设置开关。
- 隐性牵连：`crates/ui/src/ip_ownership.rs` 是唯一外连点，`UiSettings` 默认关闭与 `ownership_tooltip` 调用约束见 [INV-029](../../invariants.md)；新增任何外连/归属入口必须先过 `is_queryable` 与用户确认。
- 相关约束：[INV-029](../../invariants.md)
- 代码索引：见 [IP归属查询.md](IP归属查询.md)
- 易错点：见 [pitfalls/IP归属必须默认关闭且过滤内网地址.md](pitfalls/IP归属必须默认关闭且过滤内网地址.md)
- 决策依据：见 [decisions/IP归属默认关闭且仅发送公网IP.md](decisions/IP归属默认关闭且仅发送公网IP.md)
