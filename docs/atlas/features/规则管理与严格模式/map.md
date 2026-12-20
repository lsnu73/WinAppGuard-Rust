# 隐性依赖与模块拓扑

## 模块

### 严格模式范围链路  `crates/rules/src/strict.rs`、`crates/wfp/src/strict.rs`

- 职责：规则白名单到严格模式放行规格的转换与刷新。
- 隐性牵连：`crates/rules/src/strict.rs` 的 `StrictAllowEntry`/plan 与 `crates/wfp/src/strict.rs:StrictAllowItem`/`StrictSession` 必须同步修改；严格模式纳入显式程序且配置了作用域的允许策略规则（仅出站、非全软件、无目标 IP）；`crates/svc/src/rules.rs` 负责转换与刷新；任何新增 RuleScope/过滤条件都需同时改两处与 `admin_wfp` 集成测试。
- 相关约束：[INV-022](../../invariants.md)
- 代码索引：见 [规则管理与严格模式.md](规则管理与严格模式.md)
- 决策依据：见 [decisions/严格模式范围放行与规则篡改自愈.md](decisions/严格模式范围放行与规则篡改自愈.md)

### 通用策略规则链路  `crates/contracts/src/iprange.rs`、`crates/rules/src/{model,conflicts}.rs`、`crates/svc/src/rules.rs`、`crates/wfp/src/engine.rs`、`crates/ui/src/app/pages/rules.rs`

- 职责：策略规则从界面输入、领域校验、冲突计算、服务端保存启停与 WFP 过滤器展开的完整链路。
- 隐性牵连：`crates/contracts/src/iprange.rs:parse_ip_range_entry` 的 CIDR/范围规范化与禁止地址规则被 `Rule::new_policy`、`policy_rule_specs` 与 UI 行校验共用；`Rule` 策略字段（`programs`/`all_programs`/`remote_ips`/`scopes`/`direction`/`comment`）变化必须同步 `RuleDto`、导出文档、`RuleManager::save_policy`/`set_enabled` 与 `policy_rule_specs`；方向语义变化必须同步反方向 `RulePolicyFlowBlock` 生成、`detect_conflicts` 与规则页方向标签；WFP `FilterSpec.local_port_range` 或远端/本地端口映射变化会影响 `policy_rule_specs`；`RulesView.conflicts` 由服务端 `detect_conflicts` 写入并由规则页冲突面板消费；UI 弹窗改动需保持“通用/规则/程序”页签、系统文件对话框、运行进程快照与固定高度底栏约定。
- 相关约束：[INV-004](../../invariants.md)、[INV-008](../../invariants.md)、[INV-034](../../invariants.md)
- 代码索引：见 [规则管理与严格模式.md](规则管理与严格模式.md)
- 决策依据：见 [decisions/策略规则按条件展开且阻止优先.md](decisions/策略规则按条件展开且阻止优先.md)
- 易错点：见 [../界面外壳与连接扫描/pitfalls/弹窗底栏使用with_layout撑满剩余高度.md](../界面外壳与连接扫描/pitfalls/弹窗底栏使用with_layout撑满剩余高度.md)

### 规则篡改巡检链路  `crates/svc/src/rules.rs`、`crates/wfp/src/engine.rs`

- 职责：定期核对 WFP 中规则过滤器是否被删除并在必要时重建与刷新严格模式。
- 隐性牵连：`FirewallBackend` 提供 `rule_present/sublayer_present/ensure_sublayer_present`，WFP 后端过滤器 key 规则变化必须同步 `rule_present` 期望 key：`Allow+remote_ip` 仅要求 `RuleAllowTarget` 存在，旧 `RuleAllowOnlyBlock` 由应用/删除路径尽力清理而不再由巡检重建，否则会把正常规则误判缺失并反复重建；整程序 Block 权限标记不写持久 WFP 阻止过滤器，`rule_present` 直接返回存在，`apply_rule` 负责清理旧 `RuleBlock`/`RuleAllow` 过滤器；`RulesModule` 每 10 秒调用 `check_tamper`；`RuleManager::allows_program_any`、`blocks_program_any` 与 `apply_first_request_decision` 语义会同时影响白名单防火墙提示去重与目标放行；`RuleManager::set_firewall_active`/`terminate_blocked_connections` 调用 `corelib::close_tcp_connections_for_paths` 断开被禁止程序 IPv4 连接。`RuleManager` 的 `add_program` 冲突清理与 `load_and_apply` 迁移必须保持 Allow 与整程序 Block 互斥。
- 相关约束：[INV-022](../../invariants.md)
- 代码索引：见 [规则管理与严格模式.md](规则管理与严格模式.md)
- 决策依据：见 [decisions/严格模式范围放行与规则篡改自愈.md](decisions/严格模式范围放行与规则篡改自愈.md)
