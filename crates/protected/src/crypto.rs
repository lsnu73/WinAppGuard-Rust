//! Windows CNG（BCrypt）ECDSA P-256 密钥生成、签名/验签与 DER 编码辅助。

use std::fmt::Write as _;
use std::ptr::{null, null_mut};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::NTSTATUS;
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptExportKey, BCryptFinalizeKeyPair,
    BCryptGenRandom, BCryptGenerateKeyPair, BCryptImportKeyPair, BCryptOpenAlgorithmProvider,
    BCryptSignHash, BCryptVerifySignature, BCRYPT_ALG_HANDLE, BCRYPT_ECCPRIVATE_BLOB,
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_ECDSA_PRIVATE_P256_MAGIC,
    BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_KEY_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};

use crate::{KeyMaterial, ProtectedError};

/// P-256 SubjectPublicKeyInfo DER 固定前缀（27 字节），后接未压缩点 `X || Y`（64 字节）。
///
/// ```text
/// SEQUENCE (0x59)
///   SEQUENCE (0x13)
///     OID 1.2.840.10045.2.1 (id-ecPublicKey)
///     OID 1.2.840.10045.3.1.7 (prime256v1)
///   BIT STRING (0x42, unused=0) 0x04 || X || Y
/// ```
const P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

const P256_KEY_SIZE: usize = 32;
const ECC_PUBLIC_BLOB_LEN: usize = 8 + P256_KEY_SIZE * 2;
const ECC_PRIVATE_BLOB_LEN: usize = 8 + P256_KEY_SIZE * 3;
const RAW_SIGNATURE_LEN: usize = P256_KEY_SIZE * 2;

struct AlgHandle(BCRYPT_ALG_HANDLE);

impl Drop for AlgHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 句柄来自 BCryptOpenAlgorithmProvider 且未重复关闭。
            unsafe {
                BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }
}

struct KeyHandle(BCRYPT_KEY_HANDLE);

impl Drop for KeyHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 句柄来自 BCryptGenerateKeyPair/BCryptImportKeyPair 且未重复销毁。
            unsafe {
                BCryptDestroyKey(self.0);
            }
        }
    }
}

fn nt_error(operation: &str, status: NTSTATUS) -> ProtectedError {
    ProtectedError::Crypto(format!(
        "{operation} 失败（NTSTATUS 0x{:08X}）",
        status as u32
    ))
}

fn open_p256_algorithm() -> Result<AlgHandle, ProtectedError> {
    let mut alg: BCRYPT_ALG_HANDLE = null_mut();
    // SAFETY: 算法名称为静态常量，输出句柄由 AlgHandle 释放。
    let status =
        unsafe { BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_ECDSA_P256_ALGORITHM, null(), 0) };
    if status < 0 || alg.is_null() {
        return Err(nt_error("BCryptOpenAlgorithmProvider", status));
    }
    Ok(AlgHandle(alg))
}

fn export_key(
    key: BCRYPT_KEY_HANDLE,
    blob_type: windows_sys::core::PCWSTR,
) -> Result<Vec<u8>, ProtectedError> {
    // P-256 公钥 blob 72 字节、私钥 blob 104 字节；预留 512 字节足够。
    let mut buffer = vec![0u8; 512];
    let mut written: u32 = 0;
    // SAFETY: key 有效；output 缓冲区长度与指针匹配；written 指向栈上 u32。
    let status = unsafe {
        BCryptExportKey(
            key,
            null_mut(),
            blob_type,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut written,
            0,
        )
    };
    if status < 0 || written == 0 || written as usize > buffer.len() {
        return Err(nt_error("BCryptExportKey", status));
    }
    buffer.truncate(written as usize);
    Ok(buffer)
}

pub(crate) fn random_bytes(len: usize) -> Result<Vec<u8>, ProtectedError> {
    let mut buffer = vec![0u8; len];
    if len == 0 {
        return Ok(buffer);
    }
    // SAFETY: 使用系统首选 RNG（hAlgorithm 为 NULL），缓冲区指针与长度匹配。
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(nt_error("BCryptGenRandom", status));
    }
    Ok(buffer)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // 写入 String 不会失败。
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// 计算公钥指纹：`SHA-256(公钥字节)` 十六进制前 16 位小写字符。
pub(crate) fn fingerprint_for_public_key(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    hex_encode(&digest[..8])
}

pub(crate) fn validate_private_blob(blob: &[u8]) -> Result<(), ProtectedError> {
    if blob.len() != ECC_PRIVATE_BLOB_LEN {
        return Err(ProtectedError::Crypto(format!(
            "P-256 私钥 blob 长度无效：{}（期望 {ECC_PRIVATE_BLOB_LEN}）",
            blob.len()
        )));
    }
    let magic = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let key_size = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
    if magic != BCRYPT_ECDSA_PRIVATE_P256_MAGIC || key_size != P256_KEY_SIZE as u32 {
        return Err(ProtectedError::Crypto(
            "私钥 blob 头部不是 ECDSA P-256 私钥格式".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn public_blob_to_spki(blob: &[u8]) -> Result<Vec<u8>, ProtectedError> {
    if blob.len() != ECC_PUBLIC_BLOB_LEN {
        return Err(ProtectedError::Crypto(format!(
            "P-256 公钥 blob 长度无效：{}（期望 {ECC_PUBLIC_BLOB_LEN}）",
            blob.len()
        )));
    }
    let magic = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let key_size = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
    if magic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || key_size != P256_KEY_SIZE as u32 {
        return Err(ProtectedError::Crypto(
            "公钥 blob 头部不是 ECDSA P-256 公钥格式".to_string(),
        ));
    }
    let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len() + P256_KEY_SIZE * 2);
    spki.extend_from_slice(&P256_SPKI_PREFIX);
    spki.extend_from_slice(&blob[8..]);
    Ok(spki)
}

pub(crate) fn spki_to_public_blob(spki: &[u8]) -> Result<Vec<u8>, ProtectedError> {
    let expected_len = P256_SPKI_PREFIX.len() + P256_KEY_SIZE * 2;
    if spki.len() != expected_len || spki[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX {
        return Err(ProtectedError::Crypto(
            "公钥不是 P-256 SubjectPublicKeyInfo DER".to_string(),
        ));
    }
    let mut blob = Vec::with_capacity(ECC_PUBLIC_BLOB_LEN);
    blob.extend_from_slice(&BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes());
    blob.extend_from_slice(&(P256_KEY_SIZE as u32).to_le_bytes());
    blob.extend_from_slice(&spki[P256_SPKI_PREFIX.len()..]);
    Ok(blob)
}

/// 从 CNG 私钥 blob 中的 `X || Y` 部分派生 SPKI 公钥。
pub(crate) fn private_blob_public_spki(private_blob: &[u8]) -> Result<Vec<u8>, ProtectedError> {
    validate_private_blob(private_blob)?;
    let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len() + P256_KEY_SIZE * 2);
    spki.extend_from_slice(&P256_SPKI_PREFIX);
    // 私钥 blob 布局：header(8) || X(32) || Y(32) || d(32)。
    spki.extend_from_slice(&private_blob[8..8 + P256_KEY_SIZE * 2]);
    Ok(spki)
}

/// 用 CNG 导入一次公钥，确认 SPKI 结构合法且点位于 P-256 曲线上。
pub(crate) fn validate_public_key_spki(spki: &[u8]) -> Result<(), ProtectedError> {
    let blob = spki_to_public_blob(spki)?;
    let alg = open_p256_algorithm()?;
    let mut key: BCRYPT_KEY_HANDLE = null_mut();
    // SAFETY: alg 有效；blob 在调用期间存活；key 由 KeyHandle 释放。
    let status = unsafe {
        BCryptImportKeyPair(
            alg.0,
            null_mut(),
            BCRYPT_ECCPUBLIC_BLOB,
            &mut key,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        )
    };
    if status < 0 || key.is_null() {
        return Err(nt_error("BCryptImportKeyPair(公钥)", status));
    }
    let _key = KeyHandle(key);
    Ok(())
}

/// 生成一把新的 ECDSA P-256 密钥对。
///
/// 返回的私钥为 CNG `BCRYPT_ECCPRIVATE_BLOB`，公钥为 SPKI DER，指纹为
/// `SHA-256(SPKI DER)` 前 16 位小写十六进制。
pub fn generate_key_material() -> Result<KeyMaterial, ProtectedError> {
    let alg = open_p256_algorithm()?;
    let mut key: BCRYPT_KEY_HANDLE = null_mut();
    // SAFETY: alg 有效；256 表示 P-256 位长；key 由 KeyHandle 释放。
    let status = unsafe { BCryptGenerateKeyPair(alg.0, &mut key, 256, 0) };
    if status < 0 || key.is_null() {
        return Err(nt_error("BCryptGenerateKeyPair", status));
    }
    let key = KeyHandle(key);
    // SAFETY: key 由 BCryptGenerateKeyPair 创建，尚未 finalize。
    let status = unsafe { BCryptFinalizeKeyPair(key.0, 0) };
    if status < 0 {
        return Err(nt_error("BCryptFinalizeKeyPair", status));
    }

    let private_key = export_key(key.0, BCRYPT_ECCPRIVATE_BLOB)?;
    let public_blob = export_key(key.0, BCRYPT_ECCPUBLIC_BLOB)?;
    validate_private_blob(&private_key)?;
    let public_key = public_blob_to_spki(&public_blob)?;
    let derived = private_blob_public_spki(&private_key)?;
    if derived != public_key {
        return Err(ProtectedError::Crypto(
            "导出的公钥与私钥 blob 中的公钥不一致".to_string(),
        ));
    }
    let fingerprint = fingerprint_for_public_key(&public_key);
    Ok(KeyMaterial {
        private_key,
        public_key,
        fingerprint,
    })
}

/// 兼容旧版 C# 的 PKCS#8 私钥：若输入不是 104 字节 CNG ECC 私钥 blob，
/// 尝试以 `Pkcs8PrivateKeyBlob` 导入并导出 CNG `BCRYPT_ECCPRIVATE_BLOB`。
pub(crate) fn normalize_private_key(private_key: &[u8]) -> Result<Vec<u8>, ProtectedError> {
    if validate_private_blob(private_key).is_ok() {
        return Ok(private_key.to_vec());
    }
    if let Some(blob) = pkcs8_p256_to_cng_blob(private_key) {
        validate_private_blob(&blob)?;
        return Ok(blob);
    }
    let alg = open_p256_algorithm()?;
    let mut key: BCRYPT_KEY_HANDLE = null_mut();
    let pkcs8 = windows_sys::core::w!("Pkcs8PrivateKeyBlob");
    // SAFETY: alg 有效；private_key 在调用期间存活；key 由 KeyHandle 释放。
    let status = unsafe {
        BCryptImportKeyPair(
            alg.0,
            null_mut(),
            pkcs8,
            &mut key,
            private_key.as_ptr(),
            private_key.len() as u32,
            0,
        )
    };
    if status < 0 || key.is_null() {
        return Err(nt_error("BCryptImportKeyPair(PKCS8)", status));
    }
    let key = KeyHandle(key);
    let blob = export_key(key.0, BCRYPT_ECCPRIVATE_BLOB)?;
    validate_private_blob(&blob)?;
    Ok(blob)
}

fn der_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *data.get(*pos)?;
    *pos += 1;
    let first = *data.get(*pos)?;
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 2 {
            return None;
        }
        let mut value = 0usize;
        for _ in 0..count {
            value = (value << 8) | (*data.get(*pos)? as usize);
            *pos += 1;
        }
        value
    };
    let end = pos.checked_add(len)?;
    let content = data.get(*pos..end)?;
    *pos = end;
    Some((tag, content))
}

/// 把旧版 .NET 导出的 PKCS#8 P-256 私钥（含 SEC1 内嵌公钥）转为 CNG 私钥 blob。
fn pkcs8_p256_to_cng_blob(der: &[u8]) -> Option<Vec<u8>> {
    if der.first().copied() != Some(0x30) {
        return None;
    }
    let mut p = 0;
    let (_, outer) = der_tlv(der, &mut p)?;
    let mut p = 0;
    let (_ver, _) = der_tlv(outer, &mut p)?;
    let (_alg, _) = der_tlv(outer, &mut p)?;
    let (tag, inner) = der_tlv(outer, &mut p)?;
    if tag != 0x04 {
        return None;
    }
    let mut q = 0;
    let (_, sec1) = der_tlv(inner, &mut q)?;
    let mut r = 0;
    let (_v, _) = der_tlv(sec1, &mut r)?;
    let (d_tag, d_raw) = der_tlv(sec1, &mut r)?;
    if d_tag != 0x04 || d_raw.len() > P256_KEY_SIZE {
        return None;
    }
    let mut d = [0u8; P256_KEY_SIZE];
    d[P256_KEY_SIZE - d_raw.len()..].copy_from_slice(d_raw);
    let mut public_point: Option<&[u8]> = None;
    while r < sec1.len() {
        let (t, c) = der_tlv(sec1, &mut r)?;
        if t == 0xA1 {
            let mut s = 0;
            let (bt, bits) = der_tlv(c, &mut s)?;
            if bt == 0x03 && bits.len() == 66 && bits[0] == 0 && bits[1] == 0x04 {
                public_point = Some(&bits[1..]);
            }
        }
    }
    let point = public_point?;
    if point.len() != 1 + P256_KEY_SIZE * 2 || point[0] != 0x04 {
        return None;
    }
    let mut blob = Vec::with_capacity(ECC_PRIVATE_BLOB_LEN);
    blob.extend_from_slice(&BCRYPT_ECDSA_PRIVATE_P256_MAGIC.to_le_bytes());
    blob.extend_from_slice(&(P256_KEY_SIZE as u32).to_le_bytes());
    blob.extend_from_slice(&point[1..1 + P256_KEY_SIZE]);
    blob.extend_from_slice(&point[1 + P256_KEY_SIZE..]);
    blob.extend_from_slice(&d);
    Some(blob)
}

/// 用 CNG 私钥 blob 对数据签名（ECDSA P-256 / SHA-256），返回 DER 编码签名。
pub fn sign_with_private_key(private_key: &[u8], data: &[u8]) -> Result<Vec<u8>, ProtectedError> {
    let normalized = normalize_private_key(private_key)?;
    let private_key = normalized.as_slice();
    validate_private_blob(private_key)?;
    let alg = open_p256_algorithm()?;
    let mut key: BCRYPT_KEY_HANDLE = null_mut();
    // SAFETY: alg 有效；private_key 在调用期间存活；key 由 KeyHandle 释放。
    let status = unsafe {
        BCryptImportKeyPair(
            alg.0,
            null_mut(),
            BCRYPT_ECCPRIVATE_BLOB,
            &mut key,
            private_key.as_ptr(),
            private_key.len() as u32,
            0,
        )
    };
    if status < 0 || key.is_null() {
        return Err(nt_error("BCryptImportKeyPair(私钥)", status));
    }
    let key = KeyHandle(key);

    let digest = Sha256::digest(data);
    let mut raw = vec![0u8; RAW_SIGNATURE_LEN];
    let mut written: u32 = 0;
    // SAFETY: key 为有效私钥句柄；digest/raw 长度与指针匹配；ECDSA 不使用 padding。
    let status = unsafe {
        BCryptSignHash(
            key.0,
            null(),
            digest.as_ptr(),
            digest.len() as u32,
            raw.as_mut_ptr(),
            raw.len() as u32,
            &mut written,
            0,
        )
    };
    if status < 0 {
        return Err(nt_error("BCryptSignHash", status));
    }
    if written as usize != RAW_SIGNATURE_LEN {
        return Err(ProtectedError::Crypto(format!(
            "BCryptSignHash 返回签名长度异常：{written}"
        )));
    }
    raw_signature_to_der(&raw)
}

/// 用 SPKI DER 公钥验证签名（与 [`sign_with_private_key`] 对称，签名为 DER）。
///
/// 签名格式非法或验签不通过返回 `Ok(false)`；公钥本身非法返回 `Err`。
pub fn verify_with_public_key(
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<bool, ProtectedError> {
    let blob = spki_to_public_blob(public_key)?;
    let Some(raw_signature) = der_signature_to_raw(signature) else {
        return Ok(false);
    };
    let alg = open_p256_algorithm()?;
    let mut key: BCRYPT_KEY_HANDLE = null_mut();
    // SAFETY: alg 有效；blob 在调用期间存活；key 由 KeyHandle 释放。
    let status = unsafe {
        BCryptImportKeyPair(
            alg.0,
            null_mut(),
            BCRYPT_ECCPUBLIC_BLOB,
            &mut key,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        )
    };
    if status < 0 || key.is_null() {
        return Err(nt_error("BCryptImportKeyPair(公钥)", status));
    }
    let key = KeyHandle(key);

    let digest = Sha256::digest(data);
    // SAFETY: key 为有效公钥句柄；digest/签名长度与指针匹配；ECDSA 不使用 padding。
    let status = unsafe {
        BCryptVerifySignature(
            key.0,
            null(),
            digest.as_ptr(),
            digest.len() as u32,
            raw_signature.as_ptr(),
            raw_signature.len() as u32,
            0,
        )
    };
    Ok(status >= 0)
}

fn raw_signature_to_der(raw: &[u8]) -> Result<Vec<u8>, ProtectedError> {
    if raw.len() != RAW_SIGNATURE_LEN {
        return Err(ProtectedError::Crypto(format!(
            "ECDSA 原始签名长度无效：{}",
            raw.len()
        )));
    }
    let r = der_integer(&raw[..P256_KEY_SIZE]);
    let s = der_integer(&raw[P256_KEY_SIZE..]);
    let body_len = r.len() + s.len();
    let mut out = Vec::with_capacity(2 + body_len + 1);
    out.push(0x30);
    if body_len < 0x80 {
        out.push(body_len as u8);
    } else {
        out.push(0x81);
        out.push(body_len as u8);
    }
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    Ok(out)
}

fn der_integer(value: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < value.len() && value[start] == 0 {
        start += 1;
    }
    let trimmed = &value[start..];
    let needs_pad = trimmed[0] & 0x80 != 0;
    let len = trimmed.len() + usize::from(needs_pad);
    let mut out = Vec::with_capacity(2 + len);
    out.push(0x02);
    out.push(len as u8);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

fn der_signature_to_raw(der: &[u8]) -> Option<[u8; RAW_SIGNATURE_LEN]> {
    let mut pos = 0usize;
    if *der.first()? != 0x30 {
        return None;
    }
    pos += 1;
    let seq_len = read_der_length(der, &mut pos)?;
    if pos.checked_add(seq_len)? != der.len() {
        return None;
    }
    let r = read_der_integer(der, &mut pos)?;
    let s = read_der_integer(der, &mut pos)?;
    if pos != der.len() {
        return None;
    }
    let mut raw = [0u8; RAW_SIGNATURE_LEN];
    raw[..P256_KEY_SIZE].copy_from_slice(&r);
    raw[P256_KEY_SIZE..].copy_from_slice(&s);
    Some(raw)
}

fn read_der_length(der: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *der.get(*pos)?;
    *pos += 1;
    if first < 0x80 {
        Some(first as usize)
    } else if first == 0x81 {
        let len = *der.get(*pos)? as usize;
        *pos += 1;
        Some(len)
    } else if first == 0x82 {
        let hi = *der.get(*pos)? as usize;
        let lo = *der.get(*pos + 1)? as usize;
        *pos += 2;
        Some((hi << 8) | lo)
    } else {
        None
    }
}

fn read_der_integer(der: &[u8], pos: &mut usize) -> Option<[u8; P256_KEY_SIZE]> {
    if *der.get(*pos)? != 0x02 {
        return None;
    }
    *pos += 1;
    let len = read_der_length(der, pos)?;
    let end = pos.checked_add(len)?;
    let bytes = der.get(*pos..end)?;
    *pos = end;
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        // 空整数或负数在 ECDSA 签名中非法。
        return None;
    }
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let magnitude = &bytes[start..];
    if magnitude.len() > P256_KEY_SIZE {
        return None;
    }
    let mut out = [0u8; P256_KEY_SIZE];
    out[P256_KEY_SIZE - magnitude.len()..].copy_from_slice(magnitude);
    Some(out)
}
