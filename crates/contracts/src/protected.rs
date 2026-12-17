use crate::protocol::ServiceRequest;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock, RwLock};

/// 受保护模式 `auth.challenge` 响应。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthChallengeResponse {
    pub nonce: String,
    #[serde(default)]
    pub expires_in_seconds: u32,
    #[serde(default)]
    pub protected_mode: bool,
}

/// `auth.check` 响应（无需业务数据，仅确认会话/认证状态）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthCheckResponse {
    pub authenticated: bool,
    #[serde(default)]
    pub protected_mode: bool,
    #[serde(default)]
    pub owner: bool,
    #[serde(default)]
    pub elevated: bool,
}

/// 请求签名器：由受保护模式/所有者私钥实现，避免 `contracts` 依赖密码学库。
pub trait RequestSigner: Send + Sync {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, String>;
}

static GLOBAL_SIGNER: OnceLock<RwLock<Option<Arc<dyn RequestSigner>>>> = OnceLock::new();

fn signer_slot() -> &'static RwLock<Option<Arc<dyn RequestSigner>>> {
    GLOBAL_SIGNER.get_or_init(|| RwLock::new(None))
}

/// 设置/清除进程级默认签名器（界面启动读取受保护模式密钥后调用）。
pub fn set_global_signer(signer: Option<Arc<dyn RequestSigner>>) {
    if let Ok(mut slot) = signer_slot().write() {
        *slot = signer;
    }
}

pub fn global_signer() -> Option<Arc<dyn RequestSigner>> {
    signer_slot()
        .read()
        .ok()
        .and_then(|slot| slot.as_ref().map(Arc::clone))
}

/// 构造被签名内容：`nonce raw bytes || 去掉 auth 字段后的请求 JSON 字节`。
pub fn request_signing_bytes(
    nonce: &[u8],
    request: &ServiceRequest,
) -> Result<Vec<u8>, serde_json::Error> {
    let mut unsigned = request.clone();
    unsigned.auth = None;
    let body = serde_json::to_vec(&unsigned)?;
    let mut data = Vec::with_capacity(nonce.len() + body.len());
    data.extend_from_slice(nonce);
    data.extend_from_slice(&body);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_bytes_change_with_nonce_params_and_ignore_existing_auth() {
        let mut req = ServiceRequest::new("ping", serde_json::json!({"a": 1}));
        let first = request_signing_bytes(b"nonce-1", &req).unwrap();
        let second = request_signing_bytes(b"nonce-2", &req).unwrap();
        assert_ne!(first, second);
        let mut signed = req.clone();
        signed.auth = Some(crate::protocol::AuthEnvelope {
            nonce: "x".to_string(),
            signature: "y".to_string(),
        });
        assert_eq!(first, request_signing_bytes(b"nonce-1", &signed).unwrap());
        req.params = serde_json::json!({"a": 2});
        assert_ne!(first, request_signing_bytes(b"nonce-1", &req).unwrap());
    }

    #[test]
    fn auth_dtos_serialize_camel_case() {
        let c = AuthChallengeResponse {
            nonce: "abc".to_string(),
            expires_in_seconds: 30,
            protected_mode: true,
        };
        let text = serde_json::to_string(&c).unwrap();
        assert!(text.contains("\"expiresInSeconds\":30"));
        let check = AuthCheckResponse {
            authenticated: true,
            protected_mode: true,
            owner: true,
            elevated: false,
        };
        let back: AuthCheckResponse =
            serde_json::from_str(&serde_json::to_string(&check).unwrap()).unwrap();
        assert_eq!(back, check);
    }
}
