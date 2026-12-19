# 目标IP规则需程序与远端地址双条件

- 影响范围：`crates/wfp/src/engine.rs` 过滤规格校验与写入、`crates/svc/src/rules.rs` 规则后端、首次联网提示的目标规则。
- 复现条件：为同一程序添加 `remote_ip` 目标规则（`allow_target`/`block_target`）或调用 `add_program_target_filter_scoped`；目标为 IPv4 或 IPv6 时分别只写对应协议族出站层。

## 表象

早期 `validate_spec_fields` 明确拒绝 `app_path` 与 `ip_address` 同时存在，目标规则无法创建过滤器；此外把“仅允许目标 IP”写成一条 Permit 过滤器时，程序其它流量仍被默认放行；若用同一程序键覆盖显式 block-all 规则，过滤器 key 会冲突导致清理错乱。

## 根因

WFP 过滤器条件构建本身可以同时写入 ALE_APP_ID 与远端地址条件，限制来自校验层的旧假设；规则原有 `program_filter_key(feature,path,layer)` 不含远端 IP，不同目标规则会生成相同 key；权重上 `WEIGHT_BLOCK(0x2000) > WEIGHT_ALLOW(0x1000)`。白名单默认拦截模式下其余流量已由动态 block-all（权重 0）拦截，不再需要为每个目标规则额外写内部阻止过滤器。

## 已采用的修复

`crates/wfp/src/engine.rs` 允许 `FilterSpec` 同时携带 app_path/ip_address，新增 `program_target_filter_key(feature,path,remote_ip,layer)`、`add_program_target_filter_scoped`（仅写目标协议族对应层，拒绝 loopback/组播/未指定）与 `delete_program_target_filter`；guid.rs 新增 `WEIGHT_ALLOW_TARGET=0x3000`。`crates/svc/src/rules.rs` 对 `Allow+remote_ip` 只写 `RuleAllowTarget`（Permit 权重 `WEIGHT_ALLOW_TARGET`），并在应用/删除时尽力清理旧版本 `RuleAllowOnlyBlock` 遗留 key；`Block+remote_ip` 写 `RuleBlock` 目标阻止过滤器供手动禁止目标 IP 使用。

## 复发防护

`crates/wfp/src/engine.rs` 单测覆盖 key 分层/大小写与目标区分、允许 app+ip 校验、地址族错配拒绝；`crates/rules` 与 `crates/svc/src/rules.rs` 测试覆盖 target 规则生成/导出/导入与首次请求决策；修改键种子或权重必须同步 [INV-020](../invariants.md) 与规则后端。

## 修订缘由

白名单防火墙改造：`allow_target` 不再写 `RuleAllowOnlyBlock`，`rule_present` 篡改巡检只要求 `RuleAllowTarget` 存在，旧 key 由应用/删除路径清理；`block_target` 不再是首次请求提示的规则动作。

## 相关功能代码

- 功能文档：[../features/首次联网拦截询问/首次联网拦截询问.md](../features/首次联网拦截询问/首次联网拦截询问.md)、[../features/WFP过滤封装/WFP过滤封装.md](../features/WFP过滤封装/WFP过滤封装.md)
- 触发位置：`crates/wfp/src/engine/filters.rs:WfpEngine::add_program_target_filter_scoped`、`crates/svc/src/rules.rs:WfpBackend::apply_rule`
