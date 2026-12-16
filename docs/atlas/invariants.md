# 不可违反的硬约束

> 一条约束 = 一行带唯一编号断言 + 违反代价 + 强制点；无代码强制标「⚠️ 此条暂无代码强制，属口头约定」；修订原因写条目内「修订缘由」。编号全局唯一，下沉不重排。

- **INV-001** 协议命令声明集合、注册 Handler 集合与模块名必须精确对账，未在协议中声明的命令禁止执行。
  - 违反代价：未声明命令可能被 Router 调用或声明与实现漂移，导致权限策略失效或 UI 调用未知接口时行为不可预测。
  - 强制点：`crates/contracts/src/policy.rs:CommandPolicyTable::validate_against`；`crates/svc/src/router.rs:CommandRouter::validate` 在 `CommandRouter::new` 启动期拒绝缺失、重复或模块不一致的注册。
  - 代码索引：见 [features/控制面协议/README.md](features/控制面协议/README.md)
  - 修订缘由：空 —— 未修订

- **INV-002** 权限判定采用失败关闭：客户端身份未明确授予某访问等级时必须拒绝该命令。
  - 违反代价：未提权或无所有者的调用方可能执行写命令或新程序隔离命令，造成权限提升或绕过防火墙规则。
  - 强制点：`crates/contracts/src/policy.rs:ClientPermissions::allows` 对未知等级无放行分支，`ClientPermissions::interactive_user` 只置 `interactive=true`；`crates/svc/src/router.rs:CommandRouter::dispatch` 在调用 Handler 前检查权限并返回 `Unauthorized`。
  - 代码索引：见 [features/控制面协议/README.md](features/控制面协议/README.md)
  - 修订缘由：空 —— 未修订

- **INV-003** 控制面命名管道必须只授予 SYSTEM 与 Administrators 完全控制、交互用户仅读写，并拒绝远程客户端连接。
  - 违反代价：本机普通用户可修改管道 DACL 或删除管道，或远端主机可连接控制面并尝试调用命令。
  - 强制点：`crates/svc/src/control_plane.rs:PIPE_SDDL` 定义 `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`，`crates/svc/src/control_plane.rs:accept_loop` 在 `CreateNamedPipeW` 使用该安全描述符与 `PIPE_REJECT_REMOTE_CLIENTS`。
  - 代码索引：见 [features/服务运行时/README.md](features/服务运行时/README.md)
  - 修订缘由：空 —— 未修订

- **INV-004** 受保护进程只允许创建放行规则，禁止创建阻止规则。
  - 违反代价：用户或界面误阻止系统关键进程或 WinAppGuard 自身后可能断网、蓝屏或无法再通过界面解除拦截。
  - 强制点：`crates/wfp/src/protection.rs:validate_program_path` 在 `for_blocking=true` 时调用 `protected_reason` 并返回 `ProtectedProcess`；`crates/wfp/src/engine.rs:program_filter_specs` 仅对 `FilterAction::Block` 传入阻止校验。
  - 代码索引：见 [features/WFP过滤封装/README.md](features/WFP过滤封装/README.md)
  - 修订缘由：空 —— 未修订

- **INV-005** 持久化 WFP 对象只能在非动态会话且持久子层已存在时创建；动态会话禁止创建持久化对象。
  - 违反代价：在动态会话中请求持久对象会触发 WFP 事务不兼容错误或对象随会话消失，持久规则无法在服务重启后保留。
  - 强制点：`crates/wfp/src/engine.rs:WfpEngine::ensure_persistent_allowed` 检查 `self.dynamic` 与 `read_sublayer().persistent`，失败返回 `DynamicSessionPersistentObject` 或 `InvalidFilter`；`add_filter`、`add_program_filter` 写入前调用。
  - 代码索引：见 [features/WFP过滤封装/README.md](features/WFP过滤封装/README.md)
  - 修订缘由：空 —— 未修订

- **INV-006** 本程序 WFP 子层 GUID、子层权重、过滤器描述前缀与确定性键格式必须保持兼容，不得随意修改。
  - 违反代价：修改后既有持久过滤器会挂到旧子层或描述匹配失败，清理逻辑无法枚举和删除旧规则，系统可能残留不可见拦截。
  - 强制点：`crates/wfp/src/guid.rs:SUBLAYER_KEY`、`SUBLAYER_WEIGHT`、`build_filter_key` 与 `crates/wfp/src/naming.rs:DESCRIPTION_ROOT` 固定常量；`crates/wfp/src/engine.rs:list_our_filters` 按 `SUBLAYER_KEY` 过滤且 `remove_filters_with_prefix` 按描述前缀匹配。
  - 代码索引：见 [features/WFP过滤封装/README.md](features/WFP过滤封装/README.md)
  - 修订缘由：空 —— 未修订

- **INV-007** 状态文件损坏时必须改名保留备份且禁止静默覆盖；保存必须使用同目录临时文件、`sync_all` 与重命名覆盖目标。
  - 违反代价：损坏文件被默认值覆盖会永久丢失用户配置；直接截断写入在中途崩溃时会留下半截 JSON，下次启动再次损坏。
  - 强制点：`crates/corelib/src/state_file.rs:JsonStateFile::backup_corrupt` 把坏文件改名为 `.corrupt-<timestamp>`，`JsonStateFile::save` 写 `<文件>.tmp-<pid>` 后 `fs::rename`；`crates/corelib/src/state_file.rs` 单测覆盖损坏、空文件、旧 schema 与未来 schema。
  - 代码索引：见 [features/状态与日志存储/README.md](features/状态与日志存储/README.md)
  - 修订缘由：空 —— 未修订
