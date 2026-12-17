# 首次联网拦截询问

- 最后校验：2026-12-17（@ `master`）
- 状态：已上线

## 1. 业务需求

- 使用角色：本机桌面用户（受保护模式所有者可免 UAC 决策；传统模式经提权助手）。
- 使用场景：开启首次联网询问后，未知程序首个出站请求被动态 block-all 会话拦截，界面中央弹窗显示程序名/路径/PID/远端 IP:端口/协议/时间，用户选择允许联网、禁止联网、仅允许该目标 IP、仅禁止该目标 IP 或稍后处理；新程序页展示历史与管理开关/基线。
- 解决的问题：新程序静默联网难以控制；仅“允许/禁止整程序”无法满足只放行某个服务 IP 的场景；弹窗必须在真正拦截时触发且失败时不能出现“阻断但无提示”。
- 成功标准：默认启用但无 WFP 权限时失败降级不阻断；基线/系统程序不弹窗；同一程序 pending 去重；四种决策写入可持久化目标规则并在 WFP 正确生效；关闭/停止释放动态过滤器；ignore 仅移除本次提示不写规则。

## 2. 入口与调用链

- 规则与 WFP 基础：`crates/contracts/src/rules.rs:RuleAddRequest` 与 `crates/rules/src/model.rs:Rule::new_program_target` 支持目标规则（拒绝 loopback/组播/未指定，规则名含目标）；`crates/wfp/src/engine.rs:WfpEngine::add_program_target_filter_scoped` 写程序+远端 IP（+协议/端口）过滤器（仅目标协议族出站层），`program_target_filter_key` 含目标；`crates/wfp/src/first_request.rs:FirstRequestSession` 动态会话写基线允许（`WEIGHT_ALLOW`）+ 两层无条件 block-all（`WEIGHT_BLOCK_ALL`），记录 block filter id。
- 服务守卫：`crates/svc/src/first_request.rs:FirstRequestGuardService` 状态 first-request-prompts.json schema 1（enabled 默认 true、baseline_paths、pending 上限 64、history 上限 200、seq）；start 先 `wfp::subscribe_block_events` 再 `FirstRequestSession::start`（任一失败 `active=false` + `last_error`）；首次启用把当前 TCP 连接进程路径基线化，另加 svc/ui 与常见系统进程 extras；回调仅在 `session.is_block_filter(filter_id)` 时生成 pending（按路径去重，查找 PID），忽略基线/已允许路径。
- 决策：`FirstRequestGuardService::decide` 校验 action ∈ {allow, block, allow_target, block_target, ignore}；target 取请求覆盖或 prompt.remote_address；前四动作调用 `crates/svc/src/rules.rs:RuleManager::apply_first_request_decision`：先移除该程序所有规则再添加新规则（allow：Allow；block：Block；allow_target：Allow+remote_ip；block_target：Allow + Block+remote_ip），后端失败保留 pending 返回错误；成功后 pending 移到 history 并保存状态；ignore 仅移除。
- WFP 后端语义：`WfpBackend::apply_rule` 对 `Allow+remote_ip` 写 `RuleAllowOnlyBlock`（两层 Block，权重 `WEIGHT_BLOCK`）+ `RuleAllowTarget`（Permit，权重 `WEIGHT_ALLOW_TARGET=0x3000`）；`Block+remote_ip` 只写目标 Block；删除对称清理；严格模式在 Allow 规则变化后刷新。
- IPC/界面：路由 `query.first-request-prompts`（Read）、`write.first-request-prompt.configure`（Write）、`write.first-request-prompt.decide`（Alert）；`crates/ui/src/app.rs` 后台按 `RefreshTask::FirstRequestPrompt` 1s 轮询，全局 `egui::Window` 弹窗展示 pending（稍后处理仅本地 dismissed），新程序页提供开关/重置基线/pending 列表/历史，决策经提权通道（受保护所有者直接成功）。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/prompt.rs` | IPC DTO/请求 | `FirstRequestPromptDto`、`FirstRequestPromptView`、`FirstRequestPromptDecisionRequest` | camelCase |
| `crates/contracts/src/rules.rs` | 目标规则 DTO | `RuleDto.remote_ip`、`RuleAddRequest` | 可选字段兼容旧客户端 |
| `crates/rules/src/model.rs` | 目标规则模型 | `Rule::new_program_target`、`RuleBook::add_program_target` | 校验目标 IP |
| `crates/rules/src/naming.rs` | 目标规则名 | `build_program_rule_name_target` | 不同目标不同名 |
| `crates/wfp/src/first_request.rs` | 首次请求动态会话 | `FirstRequestSession` | 基线允许 + block-all |
| `crates/wfp/src/engine.rs` | 目标 IP 过滤器 | `add_program_target_filter_scoped`、`program_target_filter_key` | 程序+远端地址条件 |
| `crates/svc/src/first_request.rs` | 守卫服务与提示生命周期 | `FirstRequestGuardService`、`FirstRequestGuardModule` | 订阅→会话、pending/history |
| `crates/svc/src/rules.rs` | 决策与后端应用 | `RuleManager::apply_first_request_decision`、`WfpBackend` | 四决策规则映射 |
| `crates/svc/src/router.rs` | 提示命令路由 | `register_first_request_handlers` | decide 为 Alert 权限 |
| `crates/ui/src/app.rs` | 全局弹窗与页内卡片 | 首次请求弹窗、`new_programs_page` | 本地稍后处理 |

## 4. 数据流 / 关键流程

1. 启用后服务基线化当前在线程序并启动动态 block-all 会话；未被基线/规则放行的新程序出站连接命中 block-all 触发 WFP BlockEvent。
2. 事件回调匹配 block filter id 后生成 pending 提示并持久化；同一路径已有 pending 时跳过，队列满 64 丢弃。
3. 界面 1s 轮询显示中央弹窗；用户选择动作后经 IPC 更新规则状态与 WFP 过滤器，提示移入历史；选择稍后仅在本次界面会话隐藏。
4. 关闭功能清空 pending 并停止会话/订阅/线程（动态过滤器自动撤销）；服务停止保存状态、重启恢复 pending 与基线。

## 5. 对外接口

- IPC：`query.first-request-prompts`（Null → `FirstRequestPromptView`）、`write.first-request-prompt.configure`（`{enabled?, resetBaseline?}`）、`write.first-request-prompt.decide`（`FirstRequestPromptDecisionRequest`），均返回 `FirstRequestPromptView`。
- 规则：`write.rules.addProgram` 支持额外可选 `remoteIp`；规则导出 `RemoteIp` 可选字段保留目标规则。
- 数据：%ProgramData%\WinAppGuard\first-request-prompts.json schema 1（基线/pending/history/seq）；目标规则随 rules-state.json 持久化。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_SERVICE_DATA_DIR`。
- 第三方：WFP 动态会话与 block 事件订阅（需服务具备管理员/System 权限；无权限时 `active=false` 降级）。
- 数据表：不使用 SQLite。

## 7. 已知限制与注意事项

- 无 WFP 订阅/会话权限时功能保持 enabled 但 `active=false` 并记录 `last_error`，不会出现阻断无提示；需要以管理员/服务身份运行。
- 首次请求提示依赖拦截事件，可能在连接已尝试后才阻断后续包/连接；只处理有进程路径与远端地址的 block 事件。
- 基线在首次启用或显式重置时计算当前在线程序；基线外系统进程若未在 extras 中仍可能触发提示。
- `allow_target` 语义为“仅允许该目标，其余阻止”，会替换该程序既有规则；`block_target` 为“允许其余，仅阻止该目标”，同样替换该程序既有规则。决策需所有者为受保护模式认证客户端或经提权助手。
- 弹窗使用应用内窗口，最小化时依赖托盘提示且不强制抢焦点。

- 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。
## 8. 业务规则

- [INV-020](../../invariants.md) —— 首次请求决策只允许 Alert 权限主体（提权或受保护所有者）；目标 IP 规则必须同时匹配程序与合法远端地址，四种决策精确映射。
- [INV-016](../../invariants.md) —— 首次请求守卫只使用动态 WFP 会话，停止/关闭自动撤销，失败不得遗留无提示拦截。
- [INV-008](../../invariants.md) —— 配置与决策命令按权限矩阵失败关闭。

## 9. 设计理由

- [首次联网提示与目标IP规则语义](../../decisions/首次联网提示与目标IP规则语义.md) —— 用规则权威状态保存四种决策，并保证订阅成功后再启用阻断会话。

## 10. 已知坑点

- [目标IP规则需程序与远端地址双条件](../../pitfalls/目标IP规则需程序与远端地址双条件.md) —— 程序+目标需双条件过滤器，allow-target 还需 block-other 与更高权重。
- [首次请求拦截必须先订阅阻断事件再启用会话](../../pitfalls/首次请求拦截必须先订阅阻断事件再启用会话.md) —— 订阅失败必须先于会话启用前收场。
