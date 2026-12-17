# 隐性依赖与模块拓扑

## 模块

### 严格模式范围链路  `crates/rules/src/strict.rs`、`crates/wfp/src/strict.rs`

- 职责：规则白名单到严格模式放行规格的转换与刷新。
- 隐性牵连：`crates/rules/src/strict.rs` 的 `StrictAllowEntry`/plan 与 `crates/wfp/src/strict.rs:StrictAllowItem`/`StrictSession` 必须同步修改；`crates/svc/src/rules.rs` 负责转换与刷新；任何新增 RuleScope/过滤条件都需同时改两处与 `admin_wfp` 集成测试。
- 相关约束：[INV-022](../../invariants.md)
- 代码索引：见 [README.md](README.md)
- 决策依据：见 [decisions/严格模式范围放行与规则篡改自愈.md](decisions/严格模式范围放行与规则篡改自愈.md)

### 规则篡改巡检链路  `crates/svc/src/rules.rs`、`crates/wfp/src/engine.rs`

- 职责：定期核对 WFP 中规则过滤器是否被删除并在必要时重建与刷新严格模式。
- 隐性牵连：`FirewallBackend` 新增 `rule_present/sublayer_present/ensure_sublayer_present`，WFP 后端过滤器 key 规则变化（如 `RuleAllowOnlyBlock`/`RuleAllowTarget`）必须同步 `rule_present` 期望 key，否则会把正常规则误判缺失并反复重建；`RulesModule` 每 10 秒调用 `check_tamper`。
- 相关约束：[INV-022](../../invariants.md)
- 代码索引：见 [README.md](README.md)
- 决策依据：见 [decisions/严格模式范围放行与规则篡改自愈.md](decisions/严格模式范围放行与规则篡改自愈.md)
