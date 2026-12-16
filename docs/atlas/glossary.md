# 术语表

- 最后校验：2026-12-16

> 唯一作用「词 → 代码位置」；一行一实体；别名列收用户原话；锚不到代码的概念进 `README.md`「核心术语」。

## 术语

| 标准术语 | 用户说法（别名） | 代码锚点 | 一句话含义 | 易混淆项 |
|---|---|---|---|---|
| 控制面 | 「UI 调服务的管道」「IPC 服务接口」 | `crates/contracts/src/lib.rs:PIPE_NAME` | UI 与服务之间的本地命名管道协议、命令与权限边界 | WFP 数据面；`WinAppGuardSvc` 服务注册名 |
| 命令策略等级 | 「命令权限」「CommandPolicy」 | `crates/contracts/src/policy.rs:AccessLevel` | 命令声明的 4 级访问要求，默认失败关闭 | 客户端身份权限 `ClientPermissions` |
| 子层 | 「sublayer」「WFP 子层」 | `crates/wfp/src/guid.rs:SUBLAYER_KEY` | 本程序固定的 WFP 过滤器分组，所有本程序过滤器挂在其下 | WFP 层 `OUTBOUND_LAYERS` |
| 过滤器 key | 「FilterKey」「确定性 GUID」 | `crates/wfp/src/guid.rs:build_filter_key` | 由特性、程序路径与层 GUID 生成确定性 WFP 过滤器键 | WFP 返回的 filterId |
| 受保护进程 | 「不能拦的系统进程」 | `crates/wfp/src/protection.rs:protected_reason` | 只允许放行、不允许创建阻止规则的进程集合 | 任意自保护进程 |
| 模块宿主 | 「服务模块管理」「ModuleHost」 | `crates/svc/src/module.rs:ModuleHost` | 按 order 启停服务模块、隔离失败并有限重启的运行时 | Windows 服务控制管理器 SCM |
| 单实例 | 「只能开一个」「互斥体」 | `crates/corelib/src/single_instance.rs:SingleInstance` | 通过 `Local\` 命名互斥体阻止同名进程重复启动的守卫 | 服务名 `WinAppGuardSvc` |
| 新程序隔离 | 「guard 命令」「新程序拦截」 | `crates/contracts/src/commands.rs:GUARD_NEW_PROGRAM_BLOCK` | P4 预留给所有者免提权创建动态 WFP 过滤器的命令前缀 | 普通 Write 策略命令 |
