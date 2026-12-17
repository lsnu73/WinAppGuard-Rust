# 首次联网拦截询问

- 最后校验：2026-12-18（@ `master`）
- 状态：已上线

## 1. 业务需求

- 使用角色：本机桌面用户（受保护模式所有者可免 UAC 决策；传统模式经提权助手）。
- 使用场景：防火墙默认开启（白名单模式），所有未放行程序的出站请求被动态 block-all 会话拦截，界面在独立置顶弹窗窗口显示程序名/路径/PID/远端 IP:端口/协议/时间；用户选择允许联网、禁止联网、仅允许该目标 IP 或稍后处理；联网权限页顶部提供防火墙开关与局域网放行开关；待处理申请仍通过独立弹窗处理，历史记录由联网权限页聚合展示。
- 解决的问题：安装后默认放行所有程序无法控制联网；基线方式会隐式放行历史程序；仅在主窗口内弹窗在收进托盘后无法提示；主窗口或 WFP 订阅失败时不能出现“阻断但无提示”。
- 成功标准：默认开启且不自动基线化，默认仅放行内置系统进程与整程序白名单规则；局域网流量由 `allow_lan` 开关决定（默认关闭）；被拦截程序发请求后触发 pending 并弹出独立窗口；允许联网写入可持久化 Allow 规则后放行，拒绝联网只移除已有规则不创建黑名单规则；关闭防火墙开关停止动态会话使白名单失效；订阅/会话失败时 `active=false` 且有错误信息；主窗口隐藏后弹窗仍能显示。

## 2. 入口与调用链

- 规则与 WFP 基础：`crates/contracts/src/rules.rs:RuleAddRequest` 与 `crates/rules/src/model.rs:Rule::new_program_target` 支持目标规则（拒绝 loopback/组播/未指定）；`crates/wfp/src/engine.rs:WfpEngine::add_program_target_filter_scoped` 写程序+远端 IP（+协议/端口）过滤器，`FilterSpec::with_ip_range` 支持地址范围；`crates/wfp/src/first_request.rs:FirstRequestSession::start(&allowed, allow_lan)` 打开动态会话，写内置/允许程序放行（`WEIGHT_ALLOW`）、`allow_lan` 为真时按 `lan_ipv4_ranges`/`lan_ipv6_ranges` 写局域网范围放行（同权重），再写 V4/V6 两层无条件 block-all（`WEIGHT_BLOCK_ALL`），记录 block filter id；`refresh(&allowed, allow_lan)` 在同一事务替换过滤器。
- 服务守卫：`crates/svc/src/first_request.rs:FirstRequestGuardService` 状态 first-request-prompts.json schema 1（`enabled` 默认 true、`allow_lan` 默认 false、兼容保留的 `baseline_paths` 不再作为放行依据、pending 上限 64、history 上限 200、seq）；`start_runtime` 先调用 `subscribe_block_events`（内部启用 `FWPM_ENGINE_COLLECT_NET_EVENTS`）再 `FirstRequestSession::start`，任一失败即 `active=false` + `last_error`；放行清单固定为 `extras()`（svc/ui 与常见系统进程），不读取基线；`subscribe_block_events` 通过 `normalize_process_path` 将事件 NT 设备路径转为盘符路径，`FirstRequestGuardService::new` 加载状态时修复 pending/history 中旧记录的路径，`handle_block_event_inner` 处理前再次规范化；回调仅在 `session.is_block_filter(filter_id)` 时处理，忽略内置放行路径、`RuleManager::allows_program_any` 的整程序白名单、`allow_lan=true` 时的局域网目标地址；同路径已有 pending 去重，队列满丢弃。
- 配置与开关：`FirstRequestGuardService::configure` 处理 `enabled`（关闭时清空 pending 并停止订阅/会话/线程，开启时重新启动）、`allow_lan`（持久化；活动会话调用 `refresh_session` 刷新过滤器）、兼容 `reset_baseline`（仅清空旧基线字段，不再加白）；`query` 返回 `enabled`、`active`、`allow_lan`、pending、history、last_error。
- 决策：`FirstRequestGuardService::decide` 校验 action ∈ {allow, block, allow_target, block_target, ignore}；target 取请求覆盖或提示 remote_address；`ignore` 只移除提示不写规则；其余动作调用 `crates/svc/src/rules.rs:RuleManager::apply_first_request_decision`：先移除该程序全部现有规则，再按 `allow` 写入整程序 Allow、`allow_target` 写入 Allow+remote_ip、`block`/`block_target` 不写任何黑名单规则（保留默认拦截，作为兼容别名处理）；后端失败返回错误并保留 pending；成功后 pending 移入 history 并保存状态。
- WFP 后端语义：`WfpBackend::apply_rule` 对 `Allow+remote_ip` 只写 `RuleAllowTarget`（Permit，权重 `WEIGHT_ALLOW_TARGET=0x3000`），其余目标由默认 block-all 拦截，并尽力清理旧版本残留的 `RuleAllowOnlyBlock` 过滤器；删除对称清理遗留 key 与目标放行；`Block+remote_ip` 仍写目标 Block（用于手动右键禁止目标 IP 等规则）；严格模式在 Allow 规则变化后刷新。
- IPC/界面：路由 `query.first-request-prompts`（Read）、`write.first-request-prompt.configure`（Write）、`write.first-request-prompt.decide`（Alert）；`crates/ui/src/app.rs` 后台按 `RefreshTask::FirstRequestPrompt` 1s 轮询；`first_request_window` 使用 `show_viewport_immediate` 在独立视口（id `wag_first_request_prompt`，置顶、可聚焦）展示 pending，窗口为固定尺寸且不提供滚动，信息由 `first_request_dialog_metrics`、`first_request_detail_rows`、`first_request_action_specs`、`first_request_dismiss_label` 与 `first_request_dialog_hint` 纯函数生成，单张信息卡展示程序/完整路径/PID/远端地址/协议/时间六行，四项操作按钮同排展示；联网权限页顶部 `firewall_controls` 提供防火墙开关与允许局域网流量开关；`query.network-permissions` 读取 pending/history 与规则/画像聚合应用权限状态；主窗口隐藏时 `eframe::App::logic` 发送 `RequestPaintWhileHidden` 并 200ms 驱动重绘，弹窗仍可创建显示；关闭弹窗等同稍后处理，决策经提权通道（受保护所有者直接成功）。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/prompt.rs` | IPC DTO/请求 | `FirstRequestPromptDto`、`FirstRequestPromptView`、`FirstRequestPromptConfigureRequest`、`FirstRequestPromptDecisionRequest` | camelCase；`allow_lan`/`allowLan` serde default |
| `crates/contracts/src/rules.rs` | 目标规则 DTO | `RuleDto.remote_ip`、`RuleAddRequest` | 可选字段兼容旧客户端 |
| `crates/rules/src/model.rs` | 目标规则模型 | `Rule::new_program_target`、`RuleBook::add_program_target` | 校验目标 IP |
| `crates/wfp/src/first_request.rs` | 白名单防火墙动态会话 | `FirstRequestSession`、`build_specs`、`is_lan_address`、`lan_ipv4_ranges`、`lan_ipv6_ranges` | 内置放行 + 可选 LAN 范围放行 + block-all |
| `crates/wfp/src/block_events.rs` | 拦截事件订阅与路径规范化 | `subscribe_block_events`、`collect_net_events_value`、`normalize_process_path`、`device_path_to_dos` | 先启用 `FWPM_ENGINE_COLLECT_NET_EVENTS`；NT 设备路径映射为盘符路径 |
| `crates/wfp/src/engine.rs` | 目标 IP/范围过滤器 | `add_program_target_filter_scoped`、`program_target_filter_key`、`FilterSpec::with_ip_range` | 程序+远端地址/范围条件 |
| `crates/svc/src/first_request.rs` | 防火墙服务与提示生命周期 | `FirstRequestGuardService`、`FirstRequestGuardModule`、`configure`、`decide` | 订阅→会话、pending/history、allow_lan |
| `crates/svc/src/rules.rs` | 决策与后端应用 | `RuleManager::apply_first_request_decision`、`allows_program_any`、`WfpBackend` | 白名单决策映射与后端清理 |
| `crates/svc/src/router.rs` | 提示命令路由 | `register_first_request_handlers` | decide 为 Alert 权限 |
| `crates/ui/src/app.rs` | 弹窗窗口、防火墙开关与联网权限页 | `first_request_window`、`first_request_dialog_metrics`、`first_request_detail_rows`、`first_request_action_specs`、`firewall_controls`、`profiles_page` | 独立视口固定尺寸弹窗；布局与文案纯函数可单测；主窗口隐藏仍轮询；联网权限页展示状态与白名单操作 |

## 4. 数据流 / 关键流程

1. 防火墙默认启用后启动动态 block-all（V4/V6）会话并订阅 CLASSIFY_DROP；只有内置系统进程与持久 Allow 规则可放行，`allow_lan` 为真时额外放行局域网地址范围。
2. 未放行程序出站命中 block-all 触发 BlockEvent；事件解析先经 `normalize_process_path` 把 WFP 的 NT 设备路径转为盘符路径；回调校验会话 block filter id、内置路径、整程序白名单与 allow_lan 后生成 pending 并持久化；服务重启加载状态时会再次规范化 pending/history 的旧路径；同路径 pending 去重，队列满 64 丢弃。
3. 界面 1s 轮询在独立视口固定尺寸窗口显示六行信息与四个操作按钮；用户允许后写入/更新 Allow 规则，动态会话持续由 block-all 与其他 Allow 过滤器仲裁；提示移入历史；稍后仅本次界面会话隐藏。
4. 关闭防火墙开关停止订阅、会话与处理线程（动态过滤器自动撤销，白名单不再生效）；忽略/关闭后仍被拦截的可重新触发提示；服务停止保存状态、重启恢复 enabled/allow_lan/pending。

## 5. 对外接口

- IPC：`query.first-request-prompts`（Null → `FirstRequestPromptView`）、`write.first-request-prompt.configure`（`{enabled?, allowLan?, resetBaseline?}`）、`write.first-request-prompt.decide`（`FirstRequestPromptDecisionRequest`），均返回 `FirstRequestPromptView`；`FirstRequestPromptView` 含 `enabled`、`active`、`allow_lan`、`pending`、`history`、`baseline_count`、`last_error`。
- 规则：`write.rules.addProgram` 支持额外可选 `remoteIp`；规则导出 `RemoteIp` 可选字段保留目标规则；右键菜单使用同一命令创建程序/目标阻止规则。
- 数据：%ProgramData%\WinAppGuard\first-request-prompts.json schema 1（enabled/allow_lan/兼容基线/pending/history/seq）；目标规则随 rules-state.json 持久化。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_SERVICE_DATA_DIR`。
- 第三方：WFP 动态会话与 block 事件订阅（需服务具备管理员/System 权限；无权限时 `active=false` 降级）；事件订阅依赖启用 `FWPM_ENGINE_COLLECT_NET_EVENTS`。
- 数据表：不使用 SQLite。

## 7. 已知限制与注意事项

- 无 WFP 订阅/会话权限时功能保持 enabled 但 `active=false` 并记录 `last_error`，不会出现阻断无提示；需要以管理员/服务身份运行。
- 默认拦截全部出站，不自动把当前在线程序作为基线；固定放行 WinAppGuard 自身与 svchost/lsass/services/wininit/csrsrss/smss/winlogon/explorer/spoolsv/dwm 等内置系统进程，其余程序需用户允许或已有 Allow 规则。
- `allow_lan` 默认关闭；开启后对全部程序放行 IPv4 私网/回环/链路本地/组播/广播与 IPv6 回环/ULA/链路本地/组播范围，关闭时局域网同样受默认拦截约束。
- 首次请求提示依赖拦截事件，可能在连接已尝试后才阻断后续包/连接；只处理有进程路径与远端地址的 block 事件；已有整程序 Allow 规则的程序跳过提示。
- `allow_target` 语义为“仅允许该目标，其余保持默认拦截”，会替换该程序既有规则；`block`/`block_target` 只移除该程序已有规则且不写黑名单规则；决策需所有者为受保护模式认证客户端或经提权助手。
- 弹窗为独立置顶视口，关闭主窗口后仍显示；egui 不支持多视口的环境会退回内嵌窗口（此时主窗口隐藏无法显示）。弹窗固定为 `500×420` 且不可缩放，不提供滚动，内容高度与按钮宽度依赖 `first_request_dialog_metrics` 调整，扩增信息行时必须同时核对固定尺寸可容纳。
- 本功能跨模块依赖与牵连见 [map.md](map.md)；应用权限聚合页面见 [联网权限](../联网权限/README.md)。

## 8. 业务规则

- [INV-020](../../invariants.md) —— 首次请求决策只允许 Alert 权限主体；目标 IP 规则必须同时匹配程序与合法远端地址，`allow_target` 仅放行目标并由默认拦截阻止其余流量。
- [INV-031](../../invariants.md) —— 防火墙默认开启并默认拦截，内置放行清单固定，局域网流量由 `allow_lan` 决定，关闭开关停止动态会话使白名单失效。
- [INV-016](../../invariants.md) —— 首次请求守卫只使用动态 WFP 会话，停止/关闭自动撤销，失败不得遗留无提示拦截。
- [INV-008](../../invariants.md) —— 配置与决策命令按权限矩阵失败关闭。

## 9. 设计理由

- [白名单防火墙默认拦截与局域网放行](decisions/白名单防火墙默认拦截与局域网放行.md) —— 默认启用动态默认拦截、内置系统进程固定放行、局域网由用户开关决定，关闭开关即撤销白名单。
- [联网申请弹窗使用独立视口](decisions/联网申请弹窗使用独立视口.md) —— 弹窗脱离主窗口布局，主窗口隐藏到托盘后仍可显示与交互。
- [首次联网提示与目标IP规则语义](decisions/首次联网提示与目标IP规则语义.md) —— 已废弃：白名单模式下不再使用四选一中的 block_target 黑名单语义与内部 block-other 过滤器，由新决策接管。

## 10. 已知坑点

- [目标IP规则需程序与远端地址双条件](../../pitfalls/目标IP规则需程序与远端地址双条件.md) —— 程序+目标需双条件过滤器，`allow_target` 依赖默认拦截会话阻止其余流量。
- [首次请求拦截必须先订阅阻断事件再启用会话](pitfalls/首次请求拦截必须先订阅阻断事件再启用会话.md) —— 订阅失败必须先于会话启用前收场。
- [WFP网络事件订阅未启用事件收集导致0x80320013](../../pitfalls/WFP网络事件订阅未启用事件收集导致0x80320013.md) —— 订阅 CLASSIFY_DROP 前必须先用 `FwpmEngineSetOption0` 启用网络事件收集。
- [WFP事件进程路径为NT设备路径需先转盘符](../../pitfalls/WFP事件进程路径为NT设备路径需先转盘符.md) —— WFP `appId` 是 NT 设备路径，必须先经 `normalize_process_path` 转盘符再用于显示、PID 匹配与规则写入。
