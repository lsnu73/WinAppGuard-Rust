# 隐性依赖与模块拓扑

## 模块

### protected  `crates/protected/`

- 职责：ECDSA P-256 CNG 密钥/签名验签、DPAPI 用户级加密、所有者 ACL/SDDL、ProtectedStore 配置/密钥生命周期与旧 C# 配置/PKCS#8 兼容。
- 对外暴露：`ProtectedStore`、`ProtectedModeConfig`、`KeyMaterial`、`OwnerSigner`、`dpapi_protect/unprotect`、`sign_with_private_key`、`verify_with_public_key`、`current_user_sid`、`apply_owner_only_acl`、`owner_pipe_sddl`。
- 关键依赖：`svc` 与 `ui` → `protected`；`protected` 依赖 `contracts::RequestSigner` 与 `windows-sys` 密码学/安全 API。
- 隐性牵连：修改 `ProtectedModeConfig` 字段/序列化、指纹长度或密钥 blob 格式会破坏旧 C# 配置与已生成密钥（见坑点）；`owner_pipe_sddl` 变更会改变受保护管道 DACL；`request_signing_bytes`/签名格式变更会同时影响客户端与服务端验签。
- 相关约束：[INV-018](../../invariants.md)、[INV-008](../../invariants.md)
- 代码索引：见 [受保护模式与交付.md](受保护模式与交付.md)
- 易错点：见 [pitfalls/旧版受保护模式配置与PKCS8私钥兼容.md](pitfalls/旧版受保护模式配置与PKCS8私钥兼容.md)
- 决策依据：见 [decisions/受保护模式失败关闭与旧版配置兼容.md](decisions/受保护模式失败关闭与旧版配置兼容.md)

### 受保护模式安装链路  `crates/svc/src/main.rs`、`crates/svc/src/scm.rs`

- 职责：受保护模式安装/修复/轮换/重置/卸载的账户校验、原子回滚与服务 DACL。
- 隐性牵连：`crates/svc/src/main.rs` 的 `install/repair/rotate/reset/uninstall` 依赖 `protected` crate 的成对原子 store、`interactive_session_sid`/`is_current_process_elevated` 与 `crates/svc/src/scm.rs:service_dacl_sddl`/`set_service_owner_only_dacl`；修改任一账户/SDDL/回滚语义需同步测试。
- 相关约束：[INV-027](../../invariants.md)、[INV-018](../../invariants.md)
- 代码索引：见 [受保护模式与交付.md](受保护模式与交付.md)
- 易错点：见 [pitfalls/受保护模式安装失败可能残留密钥或半安装服务.md](pitfalls/受保护模式安装失败可能残留密钥或半安装服务.md)
- 决策依据：见 [decisions/受保护模式失败关闭与旧版配置兼容.md](decisions/受保护模式失败关闭与旧版配置兼容.md)
