# WFP 非管理员时引擎打开成功但枚举被拒绝

- 影响范围：`crates/wfp` 引擎测试、`svc --selftest`、`wfp-smoke` 以及任何在非管理员终端直接调用 WFP 的开发与排障。
- 复现条件：以普通用户身份运行 `WfpEngine::open(false)` 后依次调用 `ensure_sublayer`、`list_our_filters` 或 `add_program_filter`；系统允许引擎只读打开或子层读取，但过滤器枚举与写入需要管理员权限。

## 表象

```text
WAG WFP Smoke: 子层就绪: key={6b1f0d2a-8e34-4c77-9f5b-2a7d3c8e1b60} weight=0xFFFF persistent=true
失败：WFP 访问被拒绝（需要管理员或 LocalSystem 权限）[FwpmFilterCreateEnumHandle0]
提示：请在管理员 PowerShell/终端中运行 wag-wfp-smoke.exe 以验证 WFP 写入路径。
```

测试中曾假设“非管理员 `open` 一定失败”，实际 `open` 与 `ensure_sublayer(false)` 可能成功，直到 `list_our_filters` 调 `FwpmFilterCreateEnumHandle0` 才返回 `AccessDenied`。

## 根因

WFP 引擎会话打开与具体管理操作所需权限不同：`FwpmEngineOpen0` 及部分只读查询在普通用户下可成功，但过滤器枚举句柄创建和写入需要管理员或 LocalSystem 权限。调用链中第一处失败位置会随系统已存在的子层状态变化，不能只对 `open` 分支做断言。

## 已采用的修复

- `crates/wfp/tests/admin_wfp.rs` 把真实写入测试标记为 `#[ignore = "需要管理员权限与可写 WFP 会话"]`。
- `crates/wfp/src/engine.rs` 单测 `open_and_sublayer_fail_cleanly_without_admin` 对 `open`、`ensure_sublayer`、`list_our_filters` 每一步分别接受成功或 `AccessDenied`，不假设失败发生在固定步骤。
- `crates/svc/src/builtin.rs:WfpModule::start` 在失败时只标记模块降级，`crates/svc/src/selftest.rs` 允许 `wfp` 模块为 `running` 或 `failed`。
- `crates/wfp/src/bin/wfp-smoke.rs` 遇到访问拒绝时提示管理员运行并返回退出码 2。
- P1 `WfpBackend` 写规则失败时保持规则状态不变并向调用方返回错误；`RuleManager::load_and_apply` 对启动同步失败只记录 detail，不阻止控制面启动。
- P2 `AuditService` 的 WFP 拦截事件订阅失败同样只降级为连接轮询并记录错误，不阻断审计与其它模块；P3 流量模块在 Npcap 缺失/网卡打开失败时也只降级为未采集状态并显示原因。
- P4–P6 新程序守卫、反扫描、局域网服务在 WFP 动态会话打开/写入失败时同样只记录错误或降级封禁应用，不阻止控制面启动与状态保存。

## 复发防护

`crates/wfp/src/engine.rs` 的 `open_and_sublayer_fail_cleanly_without_admin` 单测覆盖非管理员降级路径；`cargo test --workspace` 在非管理员 CI 运行该测试；`svc --selftest` 允许 `wfp` 降级；管理员路径由 `admin_wfp` 忽略测试与 `wfp-smoke.exe` 单独验证。

## 修订缘由

P4–P6 复核降级语义，新安全服务沿用失败日志/状态降级而非中止启动。 P7–P9 复核：新检测服务与首次请求守卫在非管理员下同样按订阅/打开结果分步拒绝降级，保持 `active=false`/last_error 不崩溃。 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

## 相关功能代码

- 功能文档：[../features/WFP过滤封装/WFP过滤封装.md](../features/WFP过滤封装/WFP过滤封装.md)
- 触发位置：`crates/wfp/src/engine.rs:WfpEngine::open`、`crates/wfp/src/engine.rs:WfpEngine::list_our_filters`、`crates/svc/src/rules.rs:WfpBackend`
