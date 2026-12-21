# 隐性依赖与模块拓扑

## 模块

### 白名单防火墙链路  `crates/wfp/src/first_request.rs`、`crates/svc/src/first_request.rs`、`crates/svc/src/rules.rs`

- 职责：把内置系统进程、持久 Allow 规则与可选局域网范围转换为动态 WFP 放行/默认阻止过滤器，并在 block 事件上生成申请提示与决策规则。
- 隐性牵连：修改 `FirstRequestSession::start/refresh` 的 `allow_lan` 参数或 LAN 范围列表会同时影响 WFP 规格生成、`svc::first_request::refresh_session` 与局域网事件跳过判断；修改 `RuleManager::allows_program_any`、`blocks_program_any` 或 Allow/Block 权限标记语义会影响提示去重与联网权限状态；修改 `apply_first_request_decision` 的 allow/deny 语义会同时影响 `WfpBackend` 目标放行、整程序 Block 标记、现有连接断开与前端弹窗按钮；事件订阅必须先启用 `FWPM_ENGINE_COLLECT_NET_EVENTS` 再启动动态会话，否则出现“阻断无提示”或 `0x80320013`；修改 `normalize_process_path` 或盘符映射会影响块事件路径与内置/规则白名单匹配；修改 `crates/wfp/src/engine/specs.rs:ipv4_wfp_value` 的编码会影响局域网放行和目标 IP 规则；修改 `crates/corelib/src/tcp.rs:close_tcp_connections_for_paths` 会影响被禁止程序现有连接的实时断开。
- 相关约束：[INV-016](../../invariants.md)、[INV-020](../../invariants.md)、[INV-031](../../invariants.md)
- 代码索引：见 [首次联网拦截询问.md](首次联网拦截询问.md)
- 易错点：见 [pitfalls/首次请求拦截必须先订阅阻断事件再启用会话.md](pitfalls/首次请求拦截必须先订阅阻断事件再启用会话.md)、[../../pitfalls/WFP事件进程路径为NT设备路径需先转盘符.md](../../pitfalls/WFP事件进程路径为NT设备路径需先转盘符.md)、[../../pitfalls/WFP网络事件订阅未启用事件收集导致0x80320013.md](../../pitfalls/WFP网络事件订阅未启用事件收集导致0x80320013.md)、[../../pitfalls/IPv4过滤条件字节序颠倒导致局域网放行匹配公网.md](../../pitfalls/IPv4过滤条件字节序颠倒导致局域网放行匹配公网.md)
- 决策依据：见 [decisions/白名单防火墙默认拦截与局域网放行.md](decisions/白名单防火墙默认拦截与局域网放行.md)

### 联网申请弹窗链路  `crates/ui/src/app/pages/first_request.rs`、`crates/ui/src/app/pages/ip_detail.rs`、`crates/ui/src/app/pages/profiles.rs`、`crates/svc/src/first_request.rs`、`crates/contracts/src/prompt.rs`

- 职责：服务端 pending 视图经由 IPC 轮询传递到界面，在独立视口窗口中展示并回传决策；公网远端 IP 可打开 IP 地理位置详情窗口，错误在申请弹窗内展示。
- 隐性牵连：修改 `FirstRequestPromptView`/`FirstRequestPromptConfigureRequest` 字段（如 `allow_lan`/`allowLan`）必须同步 serde default、联网权限页防火墙表单行（`profiles_page`）与 `query.network-permissions` 聚合；主窗口关闭收进托盘依赖 `main_window_hidden`、`RequestPaintWhileHidden` 与 `App::logic` 200ms 重绘，改变隐藏/托盘逻辑或 1s 提示轮询会影响弹窗可见性；弹窗决策依赖 `DECIDE_FIRST_REQUEST_PROMPT` 的 Alert 权限与提权通道；修改 `first_request_remote_clickable`/`remote_ip_cell` 会改变公网 IP 点击条件，`ip_detail_from_first_request` 决定详情走独立视口还是主窗口 Modal；决策错误必须在 `first_request_action_error` 展示并清理，禁止改回主界面 toast；修改 `first_request_dialog_inner_size` 需同步固定视口尺寸与错误区高度。
- 相关约束：[INV-020](../../invariants.md)
- 代码索引：见 [首次联网拦截询问.md](首次联网拦截询问.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/联网申请弹窗使用独立视口.md](decisions/联网申请弹窗使用独立视口.md)
