# 受保护模式与交付

- 最后校验：2026-12-17（@ `master`）
- 状态：已上线

## 1. 业务需求

- 使用角色：本机所有者账户、管理员、命令行用户。
- 使用场景：管理服务安装/修复/卸载与数据清理；启用受保护模式生成/轮换/重置所有者密钥；服务启动按所有者与签名验证请求；用户通过 `ui` CLI 查询/操作规则与检测、运行 doctor、导出 CSV 与诊断包；升级时迁移旧 C# 配置与审计数据。
- 解决的问题：普通本地进程不应能静默通过控制面修改规则；旧 C# 受保护配置与密钥需要兼容升级；交付不能依赖尚未实现的大型安装器，同时要覆盖密钥销毁、失败关闭与诊断安全。
- 成功标准：受保护配置存在时仅所有者 SID 且带有效一次性 nonce 签名请求可调用，缺失/损坏配置不建控制管道；旧 C# 配置与 PKCS8 私钥可读可签；轮换/重置/卸载按规则清理密钥；`ui` CLI 支持 JSON/CSV/doctor/诊断包/退出码；`svc --migrate` 幂等迁移旧审计与规则文件。

## 2. 入口与调用链

- 密钥与文件：`crates/protected/src/store.rs:ProtectedStore` 负责 protected-mode/config.json 与 `client-key.dpapi`；`init/rotate_key/reset_owner/remove` 生成 ECDSA P-256 密钥（CNG BCrypt），私钥经用户级 DPAPI（`crates/protected/src/dpapi.rs`）加密，配置存 SPKI Base64/entropy/16 位指纹/创建时间；`load_config` 兼容旧 C# 字段（`publicKey`/`fingerprint`/`createdUtc`），`load_private_key` 将旧 PKCS#8 私钥转换为 CNG blob；`crates/protected/src/acl.rs:apply_owner_only_acl` 设置 SYSTEM+owner ACL，`owner_pipe_sddl` 生成管道 SDDL。
- 服务启动与握手：`crates/svc/src/module.rs:ServiceShared::with_rules` 加载配置；配置损坏记录 `protected_error` 使 `ControlPlaneModule::start` 失败关闭不建管道；有效时 `crates/svc/src/control_plane.rs:ControlPlaneServer` 用所有者 SID 管道路径 SDDL 并校验客户端 SID；`auth.challenge` 返回 30 秒一次性 nonce，其余请求必须带 `AuthEnvelope`，校验 nonce 消费、`contracts::request_signing_bytes` 与 `ProtectedRuntime::verify_bytes`，失败增加拒绝计数并返回 `unauthorized`。
- 客户端签名：`crates/ui/src/main.rs` 启动/CLI 时 `ProtectedStore::from_data_dir(service_data_dir).signer()` 成功则 `contracts::set_global_signer`；`crates/contracts/src/client.rs:PipeClient::request` 自动先取 challenge 再签名；`svc --elevated-ipc` 同样初始化签名器使提权助手在受保护模式下工作。
- 安装/生命周期：`crates/svc/src/main.rs:main` 分发 `--install-service [--protected-mode]`、`--repair`、`--rotate-key`、`--reset-owner`、`--uninstall-service [--keep-data]`、`--migrate`、`--recover`；scm.rs 负责服务安装、失败重启策略、更新 ImagePath、卸载删除；卸载清理 WFP 过滤器/子层、保护密钥（即使 `--keep-data`）、非 keep-data 数据目录与 HKCU Run 值。
- 迁移：`crates/svc/src/migration.rs:run_legacy_migration` 迁移 %LOCALAPPDATA%\WinAppGuard\audit\audit-*.jsonl（复制+sha256 校验后删源，冲突保留双方），把旧 rules.json 导出尝试转为 rules-state.json 并备份，其他旧文件只提示；报告 migrated/skipped/failed/details。
- CLI/诊断：`crates/ui/src/cli.rs:parse_args` 与 `run` 支持 P9 的查询、规则/网络写命令、`--json`/`--format csv`、`--export-csv`、`--doctor`、`--diagnostic-bundle`、`--lang`、退出码 0/1/2/3/4；诊断包只写 status/doctor/environment 与服务日志副本，不读取 `protected-mode`。`--elevated-ipc`、UAC 助手与 `ui` CLI 共用控制面。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/protected/src/crypto.rs` | ECDSA P-256 与密钥格式 | `generate_key_material`、`sign_with_private_key`、`verify_with_public_key`、`pkcs8_p256_to_cng_blob` | CNG BCrypt + SPKI DER + 旧 PKCS#8 转换 |
| `crates/protected/src/dpapi.rs` | DPAPI 加解密 | `dpapi_protect`、`dpapi_unprotect` | 用户级 + UI_FORBIDDEN |
| `crates/protected/src/acl.rs` | SID 与 ACL | `current_user_sid`、`apply_owner_only_acl`、`owner_pipe_sddl` | SYSTEM+owner，关闭继承 |
| `crates/protected/src/store.rs` | 配置/私钥生命周期 | `ProtectedStore`、`OwnerSigner` | 原子写、旧配置兼容 |
| `crates/contracts/src/protected.rs` | 签名协议辅助 | `RequestSigner`、`request_signing_bytes`、`AuthChallengeResponse` | 客户端/服务端共享签名字节 |
| `crates/contracts/src/client.rs` | 签名客户端 | `PipeClient::request` | 取 nonce → 签名 → 发送 |
| `crates/svc/src/protected_mode.rs` | 运行时验签与 nonce | `ProtectedRuntime`、`AuthNonceStore` | 一次性/过期清理 |
| `crates/svc/src/control_plane.rs` | 受保护管道与 SID | `ControlPlaneServer::start`、`client_permissions` | 非所有者拒绝、验签失败关闭 |
| `crates/svc/src/main.rs` | 服务生命周期 CLI | `main` | 安装/修复/轮换/重置/卸载/迁移/恢复 |
| `crates/svc/src/scm.rs` | SCM 与卸载清理 | `install_service`、`uninstall_service`、`update_service_image_path` | 失败重启策略、清理 WFP/数据 |
| `crates/svc/src/migration.rs` | 旧数据迁移 | `run_legacy_migration`、`MigrationReport` | 审计 JSONL + 旧规则导出 |
| `crates/ui/src/cli.rs` | 完整 CLI | `parse_args`、`run`、`CliCommand`、`DoctorCheck` | JSON/CSV/doctor/诊断包/退出码 |
| `crates/ui/src/main.rs` | 客户端签名器初始化 | `ProtectedBootInfo` | 启动时加载配置与 signer |
| `crates/protected/src/tests.rs` | 密码学/存储测试 | 生命周期、篡改、DPAPI、ACL | 新格式回归 |

## 4. 数据流 / 关键流程

1. 管理员安装时可初始化受保护模式：生成密钥对→DPAPI 加密私钥→写 `client-key.dpapi`/config.json→设置目录/文件 ACL 与服务安全描述符；配置损坏时服务控制平面失败关闭。
2. 客户端启动读取配置并解密私钥构造签名器；每次请求先 `auth.challenge` 取 nonce，对 `nonce||无auth请求JSON` 签名，服务端校验 SID、nonce 一次性与签名后分发。
3. 轮换/重置更新密钥与指纹并重设 ACL；卸载删除服务、清理 WFP 持久对象与密钥，按 `--keep-data` 决定是否保留数据目录。
4. `--migrate` 搬运旧审计与规则文件并输出报告；`ui` CLI/doctor/诊断包通过控制面查询或本地只读日志生成结果。

## 5. 对外接口

- 服务命令：`svc --install-service [--protected-mode]`、`--repair`、`--rotate-key`、`--reset-owner`、`--uninstall-service [--keep-data]`、`--migrate`、`--recover`、`--selftest`、`--console`、`--elevated-ipc`。
- 控制面：`auth.challenge` 返回 nonce（仅受保护模式），`auth.check` 返回认证状态；`StatusPayload` 带 `protected_mode/owner_sid/key_fingerprint/auth_rejections`。
- CLI：`ui` 支持 `--status/--list-rules/--block/--unblock/--import-rules/--network-*/--audit-tail/--connections/--dns/--ids-alerts/--doctor/--diagnostic-bundle/--export-csv/--json/--lang/--log-path` 等；退出码 0 成功、1 参数/需确认、2 执行失败、3 权限、4 未找到。
- 文件：protected-mode/config.json、`protected-mode/client-key.dpapi`、`audit/`、rules.legacy*.json、`diagnostics/bundle-<timestamp>/`。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_SERVICE_DATA_DIR`/`WAG_LOCAL_DATA_DIR`；受保护模式配置缺失时保持传统非保护模式，配置存在但损坏时失败关闭。
- 第三方：Windows CNG BCrypt、DPAPI、Win32 Token/SID/ACL/SCM API；无新增第三方 crate。
- 数据：受保护配置与私钥文件；迁移的旧审计与规则 JSON；CLI 诊断包目录。

## 7. 已知限制与注意事项

- 未提供独立安装器 exe、开始菜单/应用列表注册、PATH 配置、快捷方式或 Npcap 安装引导；交付命令复用 `svc.exe`/`ui.exe`（见 [交付命令复用svc与ui二进制](decisions/交付命令复用svc与ui二进制.md)）。
- 服务 DACL 设置依赖系统 API，部分场景仅尽力设置并记录；卸载无法删除运行中二进制，需人工清理安装目录；`--recover` 为管理员显式破坏性恢复命令。
- 迁移对无法按导出文档解析的旧 rules.json 保留源文件并计 failed，不猜测转换；旧 rule-groups.json 等仅提示不自动迁移。
- 诊断包不包含私钥/受保护配置，也不上传；CLI 写命令仍需 UAC 或受保护模式所有者签名。

- 安装/修复细节对齐旧版：`--install-service --protected-mode` 检查交互会话账户与提权账户 SID（不一致需 `--allow-owner-mismatch`）、拒绝覆盖已安装服务、强制生成新密钥并做本地签名自检，任一步失败回滚服务与新建密钥；`--repair` 按目录缺失/配置损坏/不可读/非 owner/密钥不可用分情况保留或重建密钥；`--rotate-key`/`--reset-owner` 做签名自检、服务 DACL 与运行中重启；`ProtectedStore::install_new_identity` 成对临时文件+备份回滚保护 key/config 一致性；服务 DACL 为 `D:(A;;GA;;;SY)(A;;GA;;;{owner})(A;;0x20014;;;BA)`；卸载服务删除失败即中止不删数据/密钥，`--keep-data` 仍移除 Run 项并删除受保护密钥。

- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-018](../../invariants.md) —— 受保护模式配置损坏失败关闭；仅所有者 SID + 一次性 nonce 签名请求可调用；私钥不进入日志/诊断包；卸载始终删密钥。
- [INV-008](../../invariants.md) —— 写命令需提权或受保护所有者身份，服务端按令牌/SID 判定，失败关闭。
- [INV-007](../../invariants.md) —— 受保护配置/状态原子写且损坏备份不覆盖。
- [INV-027](../../invariants.md) —— 受保护安装/修复需账户匹配检查、成对原子密钥与失败回滚、服务 DACL 含管理员只读/启动掩码；卸载失败不删数据，keep-data 也删密钥与启动项。

## 9. 设计理由

- [受保护模式失败关闭与旧版配置兼容](decisions/受保护模式失败关闭与旧版配置兼容.md) —— 保持安全边界同时兼容旧 C# 配置与 PKCS#8 私钥。
- [交付命令复用svc与ui二进制](decisions/交付命令复用svc与ui二进制.md) —— 无独立安装器时覆盖生命周期、CLI 与诊断交付。
- [协议采用v5并保留受保护模式签名位](../../decisions/协议采用v5并保留受保护模式签名位.md) —— 签名信封复用既有 v5 请求结构。

## 10. 已知坑点

- [旧版受保护模式配置与PKCS8私钥兼容](pitfalls/旧版受保护模式配置与PKCS8私钥兼容.md) —— 旧字段名与 PKCS#8 私钥需映射/转 CNG blob，否则旧安装无法升级。
- [受保护模式安装失败可能残留密钥或半安装服务](pitfalls/受保护模式安装失败可能残留密钥或半安装服务.md) —— 安装需事务化回滚、成对提交 key/config、账户匹配检查及卸载失败中止。
