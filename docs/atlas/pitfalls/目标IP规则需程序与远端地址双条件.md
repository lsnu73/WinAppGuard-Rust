# 目标IP规则需程序与远端地址双条件

- 影响范围：`crates/wfp/src/engine.rs` 过滤规格校验与写入、`crates/svc/src/rules.rs` 规则后端、首次联网提示的目标规则。
- 复现条件：为同一程序添加 `remote_ip` 目标规则（`allow_target`/`block_target`）或调用 `add_program_target_filter_scoped`；目标为 IPv4 或 IPv6 时分别只写对应协议族出站层。

## 表象

早期 `validate_spec_fields` 明确拒绝 `app_path` 与 `ip_address` 同时存在，目标规则无法创建过滤器；此外把“仅允许目标 IP”写成一条 Permit 过滤器时，程序其它流量仍被默认放行；若用同一程序键覆盖显式 block-all 规则，过滤器 key 会冲突导致清理错乱。

## 根因

WFP 过滤器条件构建本身可以同时写入 ALE_APP_ID 与远端地址条件，限制来自校验层的旧假设；规则原有 `program_filter_key(feature,path,layer)` 不含远端 IP，不同目标规则会生成相同 key；权重上 `WEIGHT_BLOCK(0x2000) > WEIGHT_ALLOW(0x1000)`，因此“仅允许目标”必须显式写“其余 block-all + 目标高权重 allow”。

## 已采用的修复

`crates/wfp/src/engine.rs` 允许 `FilterSpec` 同时携带 app_path/ip_address，新增 `program_target_filter_key(feature,path,remote_ip,layer)`、`add_program_target_filter_scoped`（仅写目标协议族对应层，拒绝 loopback/组播/未指定）与 `delete_program_target_filter`；guid.rs 新增 `WEIGHT_ALLOW_TARGET=0x3000`。`crates/svc/src/rules.rs` 对 `Allow+remote_ip` 写 `RuleAllowOnlyBlock`（两层 Block 权重 `WEIGHT_BLOCK`）+ `RuleAllowTarget`（Permit 权重 `WEIGHT_ALLOW_TARGET`），删除时对称清理；`Block+remote_ip` 只写 `RuleBlock` 目标过滤器。

## 复发防护

`crates/wfp/src/engine.rs` 单测覆盖 key 分层/大小写与目标区分、允许 app+ip 校验、地址族错配拒绝；`crates/rules` 与 `crates/svc/src/rules.rs` 测试覆盖 target 规则生成/导出/导入与首次请求决策；修改键种子或权重必须同步 [INV-020](../invariants.md) 与规则后端。

## 修订缘由

空 —— 未修订。 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

## 相关功能代码

- 功能文档：[../features/首次联网拦截询问/README.md](../features/首次联网拦截询问/README.md)、[../features/WFP过滤封装/README.md](../features/WFP过滤封装/README.md)
- 触发位置：`crates/wfp/src/engine.rs:WfpEngine::add_program_target_filter_scoped`、`crates/svc/src/rules.rs:WfpBackend::apply_rule`
