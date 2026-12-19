# 首次联网提示与目标IP规则语义

- 状态：已废弃
- 关联约束：INV-020
- 关联坑点：目标IP规则需程序与远端地址双条件、首次请求拦截必须先订阅阻断事件再启用会话

## 背景

新增交互式防火墙功能：未知程序首次出站请求被拦截后弹出窗口，用户选择允许全部、禁止全部、仅允许访问本次目标 IP、仅禁止访问本次目标 IP（或稍后处理）。这要求规则模型能表达“程序 + 单个目标 IP”的条件，并需要低权重 block-all 动态会话来触发首次拦截。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：扩展 `Rule.remote_ip` 与 WFP 目标过滤器；四种决策分别映射为 allow、block、allow+remote_ip（内部 block-other + 高权重 allow-target）、allow+block+remote_ip | 复用既有规则权威状态、导入导出、到期/分组与提权重启持久化；决策结果可审计 | 需要 WFP 同时匹配 AppId 与远端地址，allow-target 需要两个权重层 |
| B：仅提供动态 WFP 会话内的临时决策，不落规则 | 实现简单 | 服务重启后决策丢失，无法在规则页管理或导出，与“允许/禁止联网”用户预期不符 |
| C：把目标 IP 规则放进独立新模块，不接入 RuleManager | 不修改旧规则代码 | 规则列表、严格模式、导入导出与清理出现两套状态，容易漂移 |

## 结论与理由

选择 A：规则仍是唯一权威状态，目标 IP 规则随 rules-state.json 持久化。`allow_target` 规则在 WFP 中写入“程序全部阻止（权重 `WEIGHT_BLOCK`）+ 程序+目标 IP 放行（权重 `WEIGHT_ALLOW_TARGET=0x3000`）”，保证只允许该目标；`block_target` 写入程序允许全部 + 程序+目标 IP 阻止，保证仅阻断该目标。首次请求守卫使用动态 `FirstRequestSession`：权重 0 的无条件 block-all + 基线/系统程序放行；只有事件订阅成功后才会启动会话，失败则保持 `active=false`，避免“阻断却无提示”。决策后替换该程序既有规则，避免冲突残留；受保护模式所有者或无保护模式下提权客户端（Alert 权限）才可决策。

当目标规则需要支持目标网段/域名或需要按端口/协议细粒度的用户提示选项时，应重新评估规则模型与提示 UI。

## 修订缘由

已废弃：防火墙改为白名单默认拦截模式（见 [白名单防火墙默认拦截与局域网放行.md](白名单防火墙默认拦截与局域网放行.md)）。不再自动基线化当前在线程序，不再采用 `block_target` 黑名单语义，也不再为 `allow_target` 写入内部 `RuleAllowOnlyBlock` 阻止过滤器；`Allow+remote_ip` 只保留 `RuleAllowTarget` 目标放行，其余流量由默认 block-all 拦截，`block`/`block_target` 仅移除该程序已有规则。原目标 IP 双条件与订阅先于会话的约束仍分别由坑点文档与 INV-020 覆盖。

## 相关功能代码

- 功能文档：[../首次联网拦截询问.md](../首次联网拦截询问.md)
- 核心文件：`crates/rules/src/model.rs:Rule::new_program_target`、`crates/wfp/src/first_request.rs:FirstRequestSession`、`crates/wfp/src/engine/filters.rs:WfpEngine::add_program_target_filter_scoped`、`crates/svc/src/first_request.rs:FirstRequestGuardService::decide`、`crates/svc/src/rules/manager.rs:RuleManager::apply_first_request_decision`
