//! P9 受保护模式：所有者密钥、DPAPI、ECDSA P-256 签名与文件 ACL。
//!
//! # 数据格式约定
//!
//! 与 C# 参考实现（`WinAppGuard.Core.ProtectedMode`）保持语义一致：
//!
//! - **公钥**（`KeyMaterial::public_key`、`ProtectedModeConfig::public_key_spki`）：
//!   X.509 SubjectPublicKeyInfo（SPKI）DER 的 Base64，P-256 固定 91 字节
//!   （`30 59 30 13 ... 03 42 00 04 || X || Y`）。
//! - **指纹**（`KeyMaterial::fingerprint`、`ProtectedModeConfig::key_fingerprint`）：
//!   `SHA-256(SPKI DER)` 十六进制的前 16 位小写字符。
//! - **私钥**（`KeyMaterial::private_key`、`load_private_key` 返回值）：
//!   Windows CNG `BCRYPT_ECCPRIVATE_BLOB`（104 字节：magic + cbKey + X + Y + d），
//!   仅以 DPAPI 用户级加密后的形式保存在 `client-key.dpapi`。
//! - **签名**（`sign_with_private_key`、`OwnerSigner::sign` 输出）：
//!   ECDSA P-256 / SHA-256，ASN.1 DER 编码的 `SEQUENCE { INTEGER r, INTEGER s }`
//!   （CNG 内部返回的 64 字节原始签名会在本 crate 内自动转换为 DER）。
//! - **DPAPI**：`CryptProtectData` / `CryptUnprotectData` 用户级（不使用
//!   `CRYPTPROTECT_LOCAL_MACHINE`），带 `CRYPTPROTECT_UI_FORBIDDEN` 与 32 字节 entropy。
//! - **文件 ACL**：关闭继承，仅保留 SYSTEM 与所有者两条完全控制 ACE。
//! - **管道 ACL**：`owner_pipe_sddl` 生成 `D:P(A;;GA;;;SY)(A;;GRGW;;;{owner_sid})`。
//!
//! # 关于跨账户 owner 的说明
//!
//! [`ProtectedStore::init`] / [`ProtectedStore::rotate_key`] / [`ProtectedStore::reset_owner`]
//! 在写入磁盘时会为当前进程用户与 SYSTEM 设置 ACL。当传入的 `owner_sid` 不是当前
//! 进程用户时（例如管理员为其它账户预置或测试里使用其它 SID），为保持同进程内后续
//! 读取/轮换可用，会回退为“SYSTEM + 当前用户”的 ACL；跨账户部署需在目标账户上下文中
//! 再调用 [`apply_owner_only_acl`] 收紧。配置中的 `ownerSid` 始终记录调用方传入的值。

mod acl;
mod crypto;
mod dpapi;
mod store;
#[cfg(test)]
mod tests;

pub use acl::{
    account_name_for_sid, apply_owner_only_acl, current_interactive_sid, current_user_name,
    current_user_sid, interactive_session_sid, is_current_process_elevated, owner_pipe_sddl,
};
pub use crypto::{generate_key_material, sign_with_private_key, verify_with_public_key};
pub use dpapi::{dpapi_protect, dpapi_unprotect};
pub use store::{OwnerSigner, ProtectedStore};

/// 受保护模式数据目录名（位于数据目录下）。
pub const PROTECTED_MODE_DIR_NAME: &str = "protected-mode";

/// 当前受保护模式配置版本。
pub const PROTECTED_MODE_CONFIG_VERSION: u32 = 1;

/// 受保护模式的公开配置（`protected-mode/config.json`）。
///
/// 只包含公开信息：所有者 SID、公钥、entropy、指纹、创建时间；
/// 私钥绝不写入此文件。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedModeConfig {
    /// 配置版本，目前固定为 1。
    pub version: u32,
    /// 所有者 SID 字符串（例如 `S-1-5-21-...`）。
    pub owner_sid: String,
    /// ECDSA P-256 公钥（X.509 SubjectPublicKeyInfo DER）的 Base64。
    pub public_key_spki: String,
    /// DPAPI entropy（32 字节）的 Base64；不是机密。
    pub entropy: String,
    /// 公钥指纹：`SHA-256(公钥字节)` 十六进制前 16 位小写字符。
    pub key_fingerprint: String,
    /// 配置创建时间（Unix 毫秒）。
    pub created_unix_ms: i64,
}

/// 新生成的 P-256 密钥材料。
pub struct KeyMaterial {
    /// CNG `BCRYPT_ECCPRIVATE_BLOB` 原始字节（需经 DPAPI 保护后落盘）。
    pub private_key: Vec<u8>,
    /// X.509 SubjectPublicKeyInfo DER 公钥字节。
    pub public_key: Vec<u8>,
    /// 公钥指纹（SHA-256 前 16 位小写十六进制）。
    pub fingerprint: String,
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyMaterial")
            .field(
                "private_key",
                &format_args!("<{} bytes redacted>", self.private_key.len()),
            )
            .field(
                "public_key",
                &format_args!("<{} bytes>", self.public_key.len()),
            )
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// 受保护模式相关错误。
#[derive(Debug, thiserror::Error)]
pub enum ProtectedError {
    /// 文件系统读写失败。
    #[error("受保护模式 I/O 失败：{0}")]
    Io(#[from] std::io::Error),
    /// JSON 解析/序列化失败。
    #[error("受保护模式配置 JSON 处理失败：{0}")]
    Json(#[from] serde_json::Error),
    /// Base64 解码失败。
    #[error("Base64 解码失败：{0}")]
    Base64(#[from] base64::DecodeError),
    /// 配置内容损坏或字段非法。
    #[error("受保护模式配置无效：{0}")]
    InvalidConfig(String),
    /// 配置已存在，拒绝重复初始化。
    #[error("受保护模式配置已存在")]
    AlreadyInitialized,
    /// 尚未初始化或私钥文件缺失。
    #[error("受保护模式尚未初始化")]
    NotInitialized,
    /// 轮换密钥时传入的 owner 与配置不一致。
    #[error("受保护模式所有者不匹配：配置为 {expected}，传入为 {actual}")]
    OwnerMismatch { expected: String, actual: String },
    /// SID 字符串非法。
    #[error("无效的 SID：{0}")]
    InvalidSid(String),
    /// DPAPI 加解密失败。
    #[error("DPAPI 操作失败：{0}")]
    Dpapi(String),
    /// CNG/BCrypt 密码学操作失败。
    #[error("密码学操作失败：{0}")]
    Crypto(String),
    /// 令牌/SID/ACL 相关 Windows API 失败。
    #[error("Windows 安全接口失败：{0}")]
    Acl(String),
    /// 解密出的私钥派生的公钥与配置指纹不一致。
    #[error("私钥与配置里的公钥指纹不一致")]
    KeyFingerprintMismatch,
}
