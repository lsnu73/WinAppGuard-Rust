# 动态会话自建子层导致其他会话写入返回 FWP_E_WRONG_SESSION

- 影响范围：`crates/wfp` 动态会话（新程序临时阻止、网络封禁、反扫描、局域网安全、首次请求守卫、严格模式）及管理员权限下运行的 `cargo test --workspace`。
- 复现条件：系统中尚无持久/静态子层时，先由一个动态会话调用 `ensure_sublayer(false)` 创建非持久子层，再由另一个动态会话调用 `ensure_sublayer(false)`（读到已有子层）并写入过滤器；多个测试并行创建动态 `WfpEngine` 时稳定出现。

## 表象

```text
临时阻止程序失败: WFP 操作失败: WFP 调用失败 [FwpmFilterAdd0] 错误码 0x8032000C: 未知错误 0x8032000C
```

`0x8032000C` 即 `FWP_E_WRONG_SESSION`（调用来自错误的会话）。非管理员本地运行时因 `open`/写入被拒而跳过 WFP 分支，只有管理员环境（如 GitHub runner）才暴露。

## 根因

`FwpmEngineOpen0` 传入 `FWPM_SESSION_FLAG_DYNAMIC` 后，该会话内添加的对象都是动态对象，会话结束即删除；非动态会话创建的无持久标志对象是静态对象，可被所有会话共享。此前 `ensure_sublayer(false)` 直接在当前引擎句柄上调用 `FwpmSubLayerAdd0`，动态会话因此创建了一个归属自身的动态子层；其他动态会话 `read_sublayer` 成功后引用该子层添加过滤器，被 BFE 判定为跨会话引用而返回 `FWP_E_WRONG_SESSION`。

## 已采用的修复

- `crates/wfp/src/engine.rs:WfpEngine::ensure_sublayer`：动态会话请求持久子层仍返回 `DynamicSessionPersistentObject`；请求非持久子层且子层不存在时，改为打开临时非动态引擎调用 `ensure_sublayer(false)` 创建静态子层后关闭临时会话，再由当前动态会话读取；子层已存在（持久或静态）时直接复用。
- `crates/wfp/src/engine/tests.rs` 新增 `dynamic_sessions_share_static_sublayer_without_wrong_session`：两个独立动态会话先后向共享子层写入并删除过滤器，关闭其中一个会话后第三个动态会话仍可复用子层。

## 复发防护

不要在动态引擎句柄上直接创建共享子层；需要由动态会话兜底建子层时统一走临时非动态会话。管理员 CI 下运行 `cargo test -p wfp --lib engine::tests` 与 `cargo test -p svc --lib new_programs::tests` 覆盖该路径。

## 相关功能代码

- 功能文档：[../features/WFP过滤封装/WFP过滤封装.md](../features/WFP过滤封装/WFP过滤封装.md)
- 触发位置：`crates/wfp/src/engine.rs:WfpEngine::ensure_sublayer`、`crates/svc/src/new_programs.rs:NewProgramGuardService::with_engine`、`crates/svc/src/network_block.rs:NetworkBlockService::reconcile`
