# 控制面协议

- 最后校验：2026-12-18（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：桌面界面进程 `ui.exe` 与服务进程 `svc.exe`，以及后续阶段的新命令处理器。
- 使用场景：界面查询服务状态、发送命令；服务启动时校验命令声明与权限表；客户端连接本地管道收发 JSON 帧。
- 解决的问题：如果协议、命令声明、Handler 模块归属和权限策略没有统一约束，未声明命令可能被误执行或出现权限绕过；非法长度帧可能让服务端分配过多内存。
- 成功标准：`status`/`ping` 经真实命名管道往返成功；未知命令、协议版本不匹配、`auth.challenge` 返回稳定错误码；权限表与注册命令集合不一致时服务拒绝启动。

## 2. 入口与调用链

- 入口：`crates/contracts/src/client.rs:PipeClient::request` 连接 `PIPE_NAME` 并发送一条 `ServiceRequest`；测试或自检可用 `PipeClient::with_pipe_name` 指向独立管道。
- 调用链：`PipeClient::request` → `connect` 用 `CreateFileW` 重试连接，遇到 `ERROR_PIPE_BUSY` 等 `WaitNamedPipeW`，超时返回 `ClientError::Timeout` → `write_frame` 写 4 字节小端长度和 UTF-8 JSON → 服务端 `svc` 路由后返回 `ServiceResponse` → `read_frame` 读取并校验长度 → 比对响应 `id`，不一致返回 `ClientError::IdMismatch`。
- 状态映射：`PipeClient::status` 在 `response.ok == false` 时返回 `ClientError::Service { code, message }`；`data` 反序列化失败映射为 `invalid_payload`。
- 帧校验：`crates/contracts/src/protocol.rs:read_frame` 在分配负载缓冲前拒绝长度为 0 或大于 `MAX_FRAME_LEN`（4 MiB，与原版 `ServiceProtocol.MaxMessageBytes` 一致）的帧；`write_frame` 对空负载或超限负载返回 `FrameError::InvalidLength`。查询响应（如 500 条 DNS 记录约 104 KiB）可能超过旧的 64 KiB 误设上限，现回归测试覆盖超过 64 KiB 且低于 4 MiB 的响应往返。
- 策略对账：`crates/contracts/src/commands.rs:DECLARED_COMMANDS` 声明协议命令；`crates/contracts/src/policy.rs:CommandPolicyTable::from_declared` 拒绝重复声明和非新程序隔离命令使用 `OwnerTemporaryWfp`；`crates/contracts/src/policy.rs:CommandPolicyTable::validate_against` 在服务启动时要求声明集合与注册集合一一对应且模块名一致。
- 权限判定：`crates/contracts/src/policy.rs:ClientPermissions::allows` 按 `AccessLevel` 判定；`ClientPermissions::interactive_user` 只放行 `Read`，`elevated` 与 `owner` 默认 false，未确认身份时失败关闭；`crates/svc/src/control_plane.rs:authorize_and_dispatch` 将提权客户端的 `owner` 置为真以支持两条 `OwnerTemporaryWfp` guard 命令，普通交互用户仍拒绝。
- 失败分支：未声明命令返回 `ErrorCode::UnknownCommand`；协议版本不等于 `PROTOCOL_VERSION`（5）返回 `VersionMismatch`；权限不足时 Write 命令且未提权返回 `NotElevated`，其它权限不足返回 `Forbidden`；`ServiceResponse::error` 把错误码写入 `errorCode` 并把 `data` 设为 null。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/lib.rs` | 协议常量与公共导出 | `PROTOCOL_VERSION`、`PIPE_NAME`、`SERVICE_NAME` | 被 svc/ui 共用，v5 管道名与服务名固定 |
| `crates/contracts/src/protocol.rs` | 帧编解码与 DTO | `ServiceRequest`、`ServiceResponse`、`write_frame`、`read_frame`、`StatusPayload`、`ModuleState` | 依赖 serde_json；`AuthEnvelope` 仅预留；模块状态含 `disabled`/`idle` |
| `crates/contracts/src/commands.rs` | 协议命令声明 | `DECLARED_COMMANDS`、`PING`、`STATUS`、`AUTH_CHALLENGE`、`GUARD_NEW_PROGRAM_BLOCK`、`QUERY_ANTISCAN`、`QUERY_LAN` | 共 50+ 条命令；guard 两条为 `OwnerTemporaryWfp`，其余读写分级 |
| `crates/contracts/src/policy.rs` | 权限等级与策略表 | `AccessLevel`、`ClientPermissions`、`CommandPolicyTable` | 唯一策略校验点，失败关闭 |
| `crates/contracts/src/error.rs` | 错误码与展示 | `ErrorCode::as_str` | 字符串值属于线协议，不可随意改名；含 `not_elevated` |
| `crates/contracts/src/rules.rs` | 规则与严格模式 DTO | `RuleDto`、`RulesView`、`RuleWriteResult`、`StrictStatusResult` | camelCase；请求与响应结构集中定义 |
| `crates/contracts/src/records.rs` | 审计/DNS/配置完整性 DTO | `AuditEventDto`、`AuditQueryResult`、`DnsRecordDto`、`ConfigIntegrityView` | camelCase；请求默认值由 serde 提供 |
| `crates/contracts/src/traffic.rs` | 流量统计 DTO | `TrafficView`、`TrafficProgramDto`、`TrafficAdapterDto`、`TrafficDeviceDto`、`TrafficConfigRequest` | camelCase；包数/分协议字节字段；`devices` serde 默认 |
| `crates/contracts/src/process.rs` | 进程健康、程序画像与联网权限 DTO | `ProcessProfileDto`、`ProcessProfilesView`、`NetworkPermissionDto`、`NetworkPermissionsView`、`ProcessHealthDto` | camelCase；联网权限聚合视图从 crate root 导出 |
| `crates/contracts/src/security.rs` | P4/P5/P6 安全 DTO | `ValueRequest`、`GuardResult`、`AntiScanView`、`AntiScanConfigureRequest`、`LanView`、`LanBlockRequest`、`SecurityView` | camelCase；从 crate root 导出 |
| `crates/contracts/src/client.rs` | 同步管道客户端 | `PipeClient::request`、`PipeClient::status` | 依赖 Win32 `CreateFileW`/`ReadFile`/`WriteFile` |

## 4. 数据流 / 关键流程

1. 界面或自检创建 `ServiceRequest::new(command, params)`，自动分配递增请求 id 并填充协议版本 5。
2. 客户端通过命名管道写出长度前缀 JSON 帧，服务端 `svc` 读取后交由 `CommandRouter::dispatch`。
3. 服务端先校验协议版本、命令是否声明和当前权限，再调用 Handler 生成 `ServiceResponse`。
4. 客户端读取响应并核对 id；`status` 再反序列化 `StatusPayload` 为 Rust 结构。

## 5. 对外接口

- IPC：本地命名管道 `\\.\pipe\WinAppGuard.Control.v5`，每连接一帧请求对应一帧响应，帧格式为 4 字节小端长度加 UTF-8 JSON。
- 命令：已声明并注册 `ping`、`status`、`auth.challenge`、规则/严格模式/审计/DNS/配置完整性命令、`query.traffic`/`write.traffic.*`、新程序守卫 `guard.new-program.block`/`guard.new-program.release`、反扫描 `query.antiscan`/`write.antiscan.*`、局域网 `query.lan`/`lan.scan`/`lan.scan.stop`/`write.lan.*`、分类安全 `query.dns-security`/`query.ipv6-security`/`query.name-resolution` 与对应 `write.*` 命令；`auth.challenge` 防御性返回 `unauthorized`，`status` 附带规则计数、严格模式与锁网状态。命令名与 DTO 定义见 `crates/contracts/src/commands.rs`、`crates/contracts/src/rules.rs`、`crates/contracts/src/records.rs`、`crates/contracts/src/traffic.rs`、`crates/contracts/src/security.rs` 与 `crates/contracts/src/protocol.rs`。6.x 补齐新增 `query.process.profiles`（Read）、`query.network-permissions`（Read，联网权限聚合）、`query.dns-monitor`（Read）与 `write.dns-monitor.configure`（Write，需提权）；`StatusPayload` 追加进程健康与 DNS 监控字段（serde 默认兼容旧服务），命令声明与 Handler 仍由 `CommandPolicyTable::validate_against` 启动期精确对账。
- 定时任务：无。

## 6. 配置与依赖

- 环境变量：空 —— 协议常量固定在 `crates/contracts/src/lib.rs`，测试通过 `PipeClient::with_pipe_name` 覆盖管道名。
- 第三方：无外部网络依赖；Windows 命名管道与 Win32 错误码来自 `windows-sys`。
- 数据表：无。

## 7. 已知限制与注意事项

- `AuthEnvelope` 只在帧里预留 `nonce` 与 `signature` 字段，P0 没有真正的握手实现；`auth.challenge` 直接返回未授权。
- `ClientPermissions::interactive_user` 表示未提权交互用户；控制面按客户端进程令牌设置 `elevated`，并在当前阶段把提权客户端的 `owner` 置为真以执行新程序 guard 命令，真正所有者签名与免提权所有者身份仍待 P9。
- 修改命令名、错误码字符串、DTO 字段或协议版本会同时影响 `svc` 路由、控制面测试、自检和 `ui` 状态展示，见 [map.md](../../map.md)。

- P7–P9 扩展：新增 IDS/网络检测/事件链/首次请求/受保护 DTO 文件与命令；`auth.challenge` 在受保护模式返回一次性 nonce，其余命令带 `AuthEnvelope` 验签，`auth.check` 返回认证状态；`StatusPayload` 新增受保护/IDS/网络检测/事件链摘要字段；首次请求决策为 `AccessLevel::Alert`。
- 本轮 DTO 增量：`TrafficStatusDto` 新增 `sampled`（serde default）；`TrafficView` 新增 `devices`，`TrafficDeviceDto` 提供网卡设备列表；`ModuleState` 新增 `disabled`/`idle`；`NetworkPermissionDto`/`NetworkPermissionsView` 供 `query.network-permissions` 返回联网权限聚合。`IdsStatusDto` 新增 `ioc_bad_lines`、`ioc_last_attempt_unix_ms`、`ioc_dataset_generated_unix_ms`、`ioc_dataset_ip_count`、`ioc_dataset_domain_count`、`ioc_dataset_min_confidence`（均 serde default 兼容旧客户端）；`FirstRequestPromptView` 新增 `allow_lan`（serde default），`FirstRequestPromptConfigureRequest` 新增 `allow_lan`/`allowLan`（serde default 兼容旧客户端），`FirstRequestPromptDecisionRequest` 注释约定为 allow/block/allow_target/ignore 且兼容 block_target。
## 8. 业务规则

- [INV-001](../../invariants.md) —— 命令声明、模块归属与 Handler 必须精确对账，未声明命令不得执行。
- [INV-002](../../invariants.md) —— 权限判定失败关闭，未满足访问等级时拒绝命令。
- [INV-008](../../invariants.md) —— 规则、严格模式、审计、DNS、配置完整性、流量统计、新程序守卫、反扫描与局域网安全写命令只允许提权客户端调用。

## 9. 设计理由

- [协议采用 v5 并保留受保护模式签名位](../../decisions/协议采用v5并保留受保护模式签名位.md) —— 重写直接切到新协议版本，同时为受保护模式握手预留帧字段。
- [提权写命令通过 UAC 助手复用同一管道协议](../../decisions/提权写命令通过UAC助手复用同一管道协议.md) —— 提权进程复用同一协议请求写命令。
- [新程序临时阻止复用提权写路径](../../decisions/新程序临时阻止复用提权写路径.md) —— 所有者签名落地前 `OwnerTemporaryWfp` 映射到提权客户端，权限仍失败关闭。

## 10. 已知坑点

- 空 —— 本功能暂无专属坑点记录。
