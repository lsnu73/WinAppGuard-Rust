# 入站IP封禁层与地址族校验

- 影响范围：`crates/wfp/src/engine.rs` 的 `FilterSpec` 校验与 `add_inbound_ip_block`；校验过严会导致反扫描/局域网入站封禁无法写入或事务失败。
- 复现条件：在管理员 WFP 会话中为 `IPV4`/`IPV6` 地址调用入站封禁（ALE_AUTH_RECV_ACCEPT_V4/V6 层），或构造带入站层的 `FilterSpec` 与地址族配对测试。

## 表象

既有 IP 过滤实现只面向出站层（`OUTBOUND_LAYERS`），`validate_spec` 要求地址族对应层必须在出站层列表中；直接为其传入 `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6` 会返回校验错误（`InvalidFilter`），反扫描/局域网的入站 IP 封禁无法创建过滤器。

## 根因

出站规则阶段将“IP 地址族必须匹配层”的约束写死为“只能匹配出站两层”，未把入站接收授权层纳入同一族允许集合；入站封禁需要只写对应地址族的一层非持久 Block 过滤器，键种子也必须带层 GUID 以免与出站同地址过滤器冲突。

## 已采用的修复

在 `crates/wfp/src/engine.rs` 增加并导出 `INBOUND_LAYERS`（`FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6`）与 `inbound_ip_filter_key(feature, address, layer)`；`validate_spec_fields` 允许同协议族的出站或入站授权层，保持出站原有拒绝逻辑不变；`WfpEngine::add_inbound_ip_block` 按地址族只写一层、`FilterAction::Block`、`persistent=false`、描述由 `filter_description` 生成；`remove_filters_with_prefix`/按键删除沿用既有逻辑。

## 复发防护

`crates/wfp/src/engine.rs` 单测覆盖入站 key 确定性与层作用域、入站/出站层与地址族匹配（含地址族错配拒绝）；`crates/wfp/tests/admin_wfp.rs:inbound_ip_block_filter_roundtrip_v4_and_v6`（`#[ignore]`，需管理员）验证 IPv4/IPv6 入站封禁添加、幂等重加与删除清理；服务端反扫描与局域网服务单测在不打开真实 WFP 时验证状态/到期与动态会话降级路径。

## 修订缘由

P7–P9 复核：网络封禁服务复用同一入站/出站层校验逻辑，目标 IP 过滤器按协议族单层写入。

## 相关功能代码

- 功能文档：[../features/反扫描/反扫描.md](../features/反扫描/反扫描.md)、[../features/局域网安全/局域网安全.md](../features/局域网安全/局域网安全.md)、[../features/WFP过滤封装/WFP过滤封装.md](../features/WFP过滤封装/WFP过滤封装.md)
- 触发位置：`crates/wfp/src/engine/specs.rs:validate_spec_fields`、`crates/wfp/src/engine/filters.rs:WfpEngine::add_inbound_ip_block`、`crates/wfp/src/engine.rs:INBOUND_LAYERS`
