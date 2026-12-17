# 旧版受保护模式配置与PKCS8私钥兼容

- 影响范围：`crates/protected/src/store.rs` 配置读取与私钥加载、`crates/svc/src/module.rs` 服务启动受保护检测、`crates/ui/src/main.rs` 客户端签名器初始化。
- 复现条件：机器上存在原 C# 版 %ProgramData%\WinAppGuard\protected-mode\config.json（字段 `ownerSid`/`ownerName`/`publicKey`/`entropy`/`fingerprint`/`createdUtc`）与同目录 DPAPI 加密的 PKCS#8 私钥；用 Rust 版 UI 运行 `--check` 或启动服务读该目录。

## 表象

旧配置被 Rust `ProtectedModeConfig` 反序列化时报 `missing field publicKeySpki`；即使改成字段映射，`load_private_key`/签名时报私钥格式无法识别（PKCS#8 明文 138 字节，非 104 字节 CNG blob）。尝试用 CNG `BCryptImportKeyPair` 直接导入 `Pkcs8PrivateKeyBlob` 返回 `NTSTATUS 0xC00000BB`（不支持）。

## 根因

原 C# 使用 .NET `JsonNamingPolicy.CamelCase` 但属性名是 `PublicKey`、`Fingerprint`（SHA-256 完整 64 位十六进制）、`CreatedUtc`，并用 `ECDsa.ExportPkcs8PrivateKey()` 生成 PKCS#8 DER；Rust 新格式设计为 `publicKeySpki`、16 位小写指纹、`createdUnixMs` 与 CNG `BCRYPT_ECCPRIVATE_BLOB`。Windows CNG 的 `BCryptImportKeyPair` 不支持该 PKCS#8 包装格式。

## 已采用的修复

`crates/protected/src/store.rs:parse_config_bytes` 优先按新格式反序列化，失败后读取旧字段并规范化（`publicKey`→`public_key_spki`、`fingerprint` 截前 16 位小写、`createdUtc` 解析为 Unix 毫秒）。`crates/protected/src/crypto.rs:pkcs8_p256_to_cng_blob` 解析 ASN.1 PKCS#8/SEC1，提取私钥 d 与内嵌未压缩公钥点（`0x04||X||Y`），组装 CNG `BCRYPT_ECCPRIVATE_BLOB`；`normalize_private_key` 在加载/构造签名器/签名前自动转换，随后仍用配置指纹校验公钥一致。

## 复发防护

`crates/protected/src/tests.rs` 覆盖新密钥生成/签验/篡改与损坏配置拒绝；实机 `ui.exe --check` 用旧 C# 配置验证“受保护模式：已配置 / 请求签名器：可用”。修改配置字段或密钥格式必须同时补 legacy fixture 测试，禁止放宽损坏配置失败关闭路径（见 [INV-018](../invariants.md)）。

## 修订缘由

空 —— 未修订。 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

## 相关功能代码

- 功能文档：[../features/受保护模式与交付/README.md](../features/受保护模式与交付/README.md)
- 触发位置：`crates/protected/src/store.rs:ProtectedStore::load_config`、`crates/protected/src/store.rs:ProtectedStore::load_private_key`、`crates/protected/src/crypto.rs:normalize_private_key`
