//! 受保护模式文件存储：`config.json` + DPAPI 保护的 `client-key.dpapi`。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use contracts::RequestSigner;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};

use crate::acl::{apply_owner_only_acl, current_user_sid, validate_sid};
use crate::crypto::{
    fingerprint_for_public_key, generate_key_material, hex_encode, private_blob_public_spki,
    random_bytes, sign_with_private_key, validate_private_blob, validate_public_key_spki,
    verify_with_public_key,
};
use crate::dpapi::{dpapi_protect, dpapi_unprotect};
use crate::{
    ProtectedError, ProtectedModeConfig, PROTECTED_MODE_CONFIG_VERSION, PROTECTED_MODE_DIR_NAME,
};

const CONFIG_FILE_NAME: &str = "config.json";
const KEY_FILE_NAME: &str = "client-key.dpapi";
const ENTROPY_LEN: usize = 32;
const FINGERPRINT_LEN: usize = 16;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 受保护模式文件存储。
///
/// `root` 即 `protected-mode` 目录本身：
/// - `config.json`：公开配置；
/// - `client-key.dpapi`：DPAPI 用户级加密的 ECDSA P-256 私钥 blob。
pub struct ProtectedStore {
    root: PathBuf,
}

impl ProtectedStore {
    /// 以给定的 `protected-mode` 目录创建存储句柄（不触碰磁盘）。
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// 以数据目录构造：`data_dir/protected-mode`。
    pub fn from_data_dir(data_dir: &Path) -> Self {
        Self::new(data_dir.join(PROTECTED_MODE_DIR_NAME))
    }

    /// 返回 `protected-mode` 目录路径。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 返回 `config.json` 路径。
    pub fn config_path(&self) -> PathBuf {
        self.root.join(CONFIG_FILE_NAME)
    }

    /// 返回 `client-key.dpapi` 路径。
    pub fn key_path(&self) -> PathBuf {
        self.root.join(KEY_FILE_NAME)
    }

    /// 读取并严格校验配置。
    ///
    /// 配置文件不存在返回 `Ok(None)`；存在但无法读取、不是合法 JSON 或字段非法返回 `Err`。
    pub fn load_config(&self) -> Result<Option<ProtectedModeConfig>, ProtectedError> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        let config = parse_config_bytes(&bytes).map_err(|error| {
            ProtectedError::InvalidConfig(format!("{} 配置无效：{error}", path.display()))
        })?;
        validate_config(&config)?;
        Ok(Some(config))
    }

    /// 首次初始化：生成新密钥对、DPAPI 保护私钥并写入 `config.json`。
    ///
    /// 配置或私钥已存在时返回 [`ProtectedError::AlreadyInitialized`]。
    /// ACL 设置失败会失败关闭（返回错误）。
    pub fn init(&self, owner_sid: &str) -> Result<ProtectedModeConfig, ProtectedError> {
        validate_sid(owner_sid)?;
        if self.config_path().exists() || self.key_path().exists() {
            return Err(ProtectedError::AlreadyInitialized);
        }
        let acl_owner = effective_acl_owner(owner_sid);
        self.install_new_identity(owner_sid, &acl_owner, false)
    }

    /// 轮换同一所有者的密钥：生成新密钥覆盖旧私钥 blob 与配置。
    ///
    /// 若配置不存在返回 [`ProtectedError::NotInitialized`]；
    /// `owner_sid` 与配置不一致返回 [`ProtectedError::OwnerMismatch`]。
    pub fn rotate_key(&self, owner_sid: &str) -> Result<ProtectedModeConfig, ProtectedError> {
        validate_sid(owner_sid)?;
        let existing = self.load_config()?.ok_or(ProtectedError::NotInitialized)?;
        if !existing.owner_sid.eq_ignore_ascii_case(owner_sid) {
            return Err(ProtectedError::OwnerMismatch {
                expected: existing.owner_sid,
                actual: owner_sid.to_string(),
            });
        }
        let acl_owner = effective_acl_owner(owner_sid);
        for _ in 0..4 {
            let config = self.install_new_identity(owner_sid, &acl_owner, true)?;
            if !config
                .key_fingerprint
                .eq_ignore_ascii_case(&existing.key_fingerprint)
            {
                return Ok(config);
            }
        }
        Err(ProtectedError::Crypto(
            "密钥轮换未能生成不同的公钥指纹".to_string(),
        ))
    }

    /// 重置所有者：为新所有者生成全新密钥并覆盖配置。
    ///
    /// 即使旧配置损坏也允许通过重置恢复。
    pub fn reset_owner(&self, new_owner_sid: &str) -> Result<ProtectedModeConfig, ProtectedError> {
        validate_sid(new_owner_sid)?;
        let previous = self.load_config().ok().flatten();
        let previous_fingerprint = previous.as_ref().map(|c| c.key_fingerprint.clone());
        let had_files = self.config_path().exists() || self.key_path().exists();
        let acl_owner = effective_acl_owner(new_owner_sid);
        for _ in 0..4 {
            let config = self.install_new_identity(new_owner_sid, &acl_owner, had_files)?;
            let reused = previous_fingerprint
                .as_deref()
                .is_some_and(|old| old.eq_ignore_ascii_case(&config.key_fingerprint));
            if !reused {
                return Ok(config);
            }
        }
        Err(ProtectedError::Crypto(
            "重置所有者未能生成不同的公钥指纹".to_string(),
        ))
    }

    /// 删除 `config.json` 与 `client-key.dpapi`，并尽力删除目录。
    ///
    /// 返回是否实际删除了至少一个文件；两文件都不存在时返回 `Ok(false)`。
    pub fn remove(&self) -> Result<bool, ProtectedError> {
        let mut removed_any = false;
        for path in [self.config_path(), self.key_path()] {
            match fs::remove_file(&path) {
                Ok(()) => removed_any = true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(ProtectedError::Io(error)),
            }
        }
        if self.root.exists() {
            // 目录可能还有其他文件或被占用；尽力删除，失败不视为错误。
            let _ = fs::remove_dir(&self.root);
        }
        Ok(removed_any)
    }

    /// 解密并校验私钥 blob，返回 CNG `BCRYPT_ECCPRIVATE_BLOB` 明文。
    pub fn load_private_key(&self) -> Result<Vec<u8>, ProtectedError> {
        let config = self.load_config()?.ok_or(ProtectedError::NotInitialized)?;
        let key_path = self.key_path();
        if !key_path.exists() {
            return Err(ProtectedError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("受保护模式私钥文件不存在：{}", key_path.display()),
            )));
        }
        let blob = fs::read(&key_path)?;
        let entropy = BASE64
            .decode(&config.entropy)
            .map_err(|error| ProtectedError::InvalidConfig(format!("entropy 无效：{error}")))?;
        let raw_private_key = dpapi_unprotect(&blob, &entropy)?;
        let private_key = crate::crypto::normalize_private_key(&raw_private_key)?;
        let derived_public = private_blob_public_spki(&private_key)?;
        let fingerprint = fingerprint_for_public_key(&derived_public);
        if !fingerprint.eq_ignore_ascii_case(&config.key_fingerprint) {
            return Err(ProtectedError::KeyFingerprintMismatch);
        }
        Ok(private_key)
    }

    /// 解密私钥并构造可供 `contracts` 使用的签名器。
    pub fn signer(&self) -> Result<OwnerSigner, ProtectedError> {
        let private_key = self.load_private_key()?;
        Ok(OwnerSigner { private_key })
    }

    /// 使用配置中的公钥验证签名（与 [`OwnerSigner`] 的 DER 签名对称）。
    pub fn verify_bytes(&self, data: &[u8], signature: &[u8]) -> Result<bool, ProtectedError> {
        let config = self.load_config()?.ok_or(ProtectedError::NotInitialized)?;
        let public_key = BASE64
            .decode(&config.public_key_spki)
            .map_err(|error| ProtectedError::InvalidConfig(format!("公钥 Base64 无效：{error}")))?;
        verify_with_public_key(&public_key, data, signature)
    }

    fn install_new_identity(
        &self,
        owner_sid: &str,
        acl_owner: &str,
        overwrite: bool,
    ) -> Result<ProtectedModeConfig, ProtectedError> {
        let material = generate_key_material()?;
        let entropy = random_bytes(ENTROPY_LEN)?;
        let blob = dpapi_protect(&material.private_key, &entropy)?;
        let config = ProtectedModeConfig {
            version: PROTECTED_MODE_CONFIG_VERSION,
            owner_sid: owner_sid.to_string(),
            public_key_spki: BASE64.encode(&material.public_key),
            entropy: BASE64.encode(&entropy),
            key_fingerprint: material.fingerprint,
            created_unix_ms: now_unix_ms(),
        };

        fs::create_dir_all(&self.root)?;
        apply_owner_only_acl(&self.root, acl_owner, true)?;

        let config_json = serde_json::to_vec_pretty(&config)?;
        // 先写密钥、后写配置：中途失败时旧配置配不上新密钥，服务会失败关闭。
        let write_result = (|| -> Result<(), ProtectedError> {
            write_atomic(&self.key_path(), &blob, acl_owner)?;
            write_atomic(&self.config_path(), &config_json, acl_owner)?;
            Ok(())
        })();
        if let Err(error) = write_result {
            if !overwrite {
                let _ = fs::remove_file(self.key_path());
                let _ = fs::remove_file(self.config_path());
            }
            return Err(error);
        }

        // 落盘后立刻做一次真实 DPAPI + 指纹往返验证。
        match self.load_private_key() {
            Ok(loaded) => {
                let derived = private_blob_public_spki(&loaded)?;
                let fingerprint = fingerprint_for_public_key(&derived);
                if !fingerprint.eq_ignore_ascii_case(&config.key_fingerprint) {
                    return Err(ProtectedError::KeyFingerprintMismatch);
                }
                Ok(config)
            }
            Err(error) => {
                if !overwrite {
                    let _ = fs::remove_file(self.key_path());
                    let _ = fs::remove_file(self.config_path());
                }
                Err(error)
            }
        }
    }
}

fn parse_config_bytes(bytes: &[u8]) -> Result<ProtectedModeConfig, String> {
    if let Ok(config) = serde_json::from_slice::<ProtectedModeConfig>(bytes) {
        return Ok(config);
    }
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("不是合法 JSON：{e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "配置不是 JSON 对象".to_string())?;
    let get_str = |name: &str| obj.get(name).and_then(|v| v.as_str()).map(str::to_string);
    let version = obj
        .get("version")
        .and_then(|v| v.as_u64())
        .unwrap_or(PROTECTED_MODE_CONFIG_VERSION as u64) as u32;
    let owner_sid = get_str("ownerSid").ok_or_else(|| "缺少 ownerSid".to_string())?;
    let public_key_spki = get_str("publicKeySpki")
        .or_else(|| get_str("publicKey"))
        .ok_or_else(|| "缺少 publicKeySpki/publicKey".to_string())?;
    let entropy = get_str("entropy").ok_or_else(|| "缺少 entropy".to_string())?;
    let key_fingerprint = get_str("keyFingerprint")
        .or_else(|| get_str("fingerprint"))
        .map(|fp| {
            fp.chars()
                .take(FINGERPRINT_LEN)
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .ok_or_else(|| "缺少 keyFingerprint/fingerprint".to_string())?;
    let created_unix_ms = obj
        .get("createdUnixMs")
        .and_then(|v| v.as_i64())
        .or_else(|| get_str("createdUtc").and_then(|s| parse_iso_utc_ms(&s)))
        .unwrap_or(1);
    Ok(ProtectedModeConfig {
        version,
        owner_sid,
        public_key_spki,
        entropy,
        key_fingerprint,
        created_unix_ms,
    })
}

fn parse_iso_utc_ms(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    let num = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let days = days_from_civil(y, m, d)?;
    Some(((days * 86400) + hh * 3600 + mm * 60 + ss) * 1000)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

fn validate_config(config: &ProtectedModeConfig) -> Result<(), ProtectedError> {
    if config.version != PROTECTED_MODE_CONFIG_VERSION {
        return Err(ProtectedError::InvalidConfig(format!(
            "不认识的配置版本：{}（期望 {PROTECTED_MODE_CONFIG_VERSION}）",
            config.version
        )));
    }
    validate_sid(&config.owner_sid)
        .map_err(|error| ProtectedError::InvalidConfig(format!("ownerSid 无效：{error}")))?;

    if config.public_key_spki.is_empty() {
        return Err(ProtectedError::InvalidConfig(
            "publicKeySpki 不能为空".to_string(),
        ));
    }
    let public_key = BASE64.decode(&config.public_key_spki).map_err(|error| {
        ProtectedError::InvalidConfig(format!("publicKeySpki 不是合法 Base64：{error}"))
    })?;
    validate_public_key_spki(&public_key)
        .map_err(|error| ProtectedError::InvalidConfig(format!("publicKeySpki 无效：{error}")))?;
    let expected_fingerprint = fingerprint_for_public_key(&public_key);
    if config.key_fingerprint.len() != FINGERPRINT_LEN
        || !config
            .key_fingerprint
            .eq_ignore_ascii_case(&expected_fingerprint)
    {
        return Err(ProtectedError::InvalidConfig(
            "publicKeySpki 与 keyFingerprint 不一致".to_string(),
        ));
    }

    let entropy = BASE64.decode(&config.entropy).map_err(|error| {
        ProtectedError::InvalidConfig(format!("entropy 不是合法 Base64：{error}"))
    })?;
    if entropy.len() != ENTROPY_LEN {
        return Err(ProtectedError::InvalidConfig(format!(
            "entropy 必须是 {ENTROPY_LEN} 字节，实际 {} 字节",
            entropy.len()
        )));
    }

    if config.created_unix_ms <= 0 {
        return Err(ProtectedError::InvalidConfig(
            "createdUnixMs 缺失或非法".to_string(),
        ));
    }
    Ok(())
}

/// 写文件时使用的 ACL 所有者：优先传入的 owner_sid；若它不是当前进程用户，
/// 回退为当前用户以保持同进程后续读取/轮换可用（配置里的 ownerSid 不受影响）。
fn effective_acl_owner(owner_sid: &str) -> String {
    match current_user_sid() {
        Ok(current) if !owner_sid.eq_ignore_ascii_case(&current) => current,
        _ => owner_sid.to_string(),
    }
}

fn now_unix_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => {
            let millis = duration.as_millis().min(i64::MAX as u128) as i64;
            millis.max(1)
        }
        Err(_) => 1,
    }
}

fn wide_os(value: &std::ffi::OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn move_file_replace(from: &Path, to: &Path) -> Result<(), ProtectedError> {
    let from_wide = wide_os(from.as_os_str());
    let to_wide = wide_os(to.as_os_str());
    // SAFETY: 两个路径均以 NUL 结尾且在调用期间存活。
    let ok = unsafe {
        MoveFileExW(
            from_wide.as_ptr(),
            to_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        // SAFETY: 仅在 MoveFileExW 失败后立即读取错误码。
        let code = unsafe { GetLastError() };
        return Err(ProtectedError::Io(std::io::Error::from_raw_os_error(
            code as i32,
        )));
    }
    Ok(())
}

fn write_atomic(path: &Path, data: &[u8], acl_owner: &str) -> Result<(), ProtectedError> {
    let parent = path.parent().ok_or_else(|| {
        ProtectedError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "受保护模式文件路径缺少父目录",
        ))
    })?;
    fs::create_dir_all(parent)?;
    let base_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("protected");
    let random_token = hex_encode(&random_bytes(8)?);
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(
        ".{base_name}.tmp-{}-{counter}-{random_token}",
        std::process::id()
    ));

    let result = (|| -> Result<(), ProtectedError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        // 先设 ACL 再写内容：已打开的句柄仍可写，临时文件从第一字节起只对 SYSTEM + 所有者开放。
        apply_owner_only_acl(&temp_path, acl_owner, false)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        move_file_replace(&temp_path, path)?;
        apply_owner_only_acl(path, acl_owner, false)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

/// 所有者签名器：把 CNG 私钥 blob 适配成 `contracts::RequestSigner`。
#[derive(Clone)]
pub struct OwnerSigner {
    private_key: Vec<u8>,
}

impl OwnerSigner {
    /// 从 CNG `BCRYPT_ECCPRIVATE_BLOB` 明文私钥构造签名器。
    pub fn from_private_key(private_key: Vec<u8>) -> Result<Self, ProtectedError> {
        let private_key = crate::crypto::normalize_private_key(&private_key)?;
        validate_private_blob(&private_key)?;
        Ok(Self { private_key })
    }
}

impl std::fmt::Debug for OwnerSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerSigner")
            .field(
                "private_key",
                &format_args!("<{} bytes redacted>", self.private_key.len()),
            )
            .finish()
    }
}

impl RequestSigner for OwnerSigner {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        sign_with_private_key(&self.private_key, data).map_err(|error| error.to_string())
    }
}
