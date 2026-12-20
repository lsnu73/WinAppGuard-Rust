use crate::error::ErrorCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// 单帧最大长度：4 MiB（与原版 ServiceProtocol.MaxMessageBytes 一致）。
pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// 受保护模式的签名信封（P0 仅预留字段，P9 接入 ECDSA P-256 + nonce）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthEnvelope {
    pub nonce: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceRequest {
    pub id: u64,
    pub protocol_version: u32,
    pub command: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthEnvelope>,
}

impl ServiceRequest {
    pub fn new(command: impl Into<String>, params: serde_json::Value) -> Self {
        Self {
            id: NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed),
            protocol_version: crate::PROTOCOL_VERSION,
            command: command.into(),
            params,
            auth: None,
        }
    }

    pub fn with_id(mut self, id: u64) -> Self {
        self.id = id;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub data: serde_json::Value,
}

impl ServiceResponse {
    pub fn ok(id: u64, data: serde_json::Value) -> Self {
        Self {
            id,
            ok: true,
            error_code: None,
            message: None,
            data,
        }
    }

    pub fn error(id: u64, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            error_code: Some(code.as_str().to_string()),
            message: Some(message.into()),
            data: serde_json::Value::Null,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleState {
    Stopped,
    Disabled,
    Idle,
    Starting,
    Running,
    Degraded,
    Failed,
}

impl ModuleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Disabled => "disabled",
            Self::Idle => "idle",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModuleStatus {
    pub name: String,
    pub state: ModuleState,
    pub detail: String,
    pub restarts: u32,
    /// 功能开关当前状态；`None` 表示该模块不支持在健康度页切换。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StatusPayload {
    pub service_name: String,
    pub service_version: String,
    pub protocol_version: u32,
    pub started_unix_ms: i64,
    pub uptime_ms: u64,
    pub pid: u32,
    pub modules: Vec<ModuleStatus>,
    #[serde(default)]
    pub block_rule_count: u32,
    #[serde(default)]
    pub allow_rule_count: u32,
    #[serde(default)]
    pub ip_rule_count: u32,
    #[serde(default)]
    pub strict_mode_active: bool,
    #[serde(default)]
    pub strict_mode_permitted_count: u32,
    #[serde(default)]
    pub strict_mode_lockdown_active: bool,
    #[serde(default)]
    pub strict_mode_lockdown_remaining_seconds: u64,
    #[serde(default)]
    pub protected_mode: bool,
    #[serde(default)]
    pub owner_sid: Option<String>,
    #[serde(default)]
    pub key_fingerprint: Option<String>,
    #[serde(default)]
    pub auth_rejections: u64,
    #[serde(default)]
    pub ids_enabled: bool,
    #[serde(default)]
    pub ids_collecting: bool,
    #[serde(default)]
    pub ids_alerts_new: u32,
    #[serde(default)]
    pub network_detection_enabled: bool,
    #[serde(default)]
    pub network_detection_collecting: bool,
    #[serde(default)]
    pub network_alerts_new: u32,
    #[serde(default)]
    pub incidents_active: u32,
    #[serde(default)]
    pub process_monitor_running: bool,
    #[serde(default)]
    pub process_table_entries: usize,
    #[serde(default)]
    pub process_events_seen: u64,
    #[serde(default)]
    pub process_events_lost: u64,
    #[serde(default)]
    pub process_lolbin_matches: u64,
    #[serde(default)]
    pub dns_bypass_count: u64,
    #[serde(default)]
    pub dns_bypass_last_remote: Option<String>,
    #[serde(default)]
    pub dns_bypass_last_unix_ms: Option<i64>,
    #[serde(default)]
    pub dns_ttl_domains: usize,
    #[serde(default)]
    pub dns_ttl_short_domains: usize,
    #[serde(default)]
    pub dns_ttl_suspicious_domains: usize,
    #[serde(default)]
    pub dns_monitor_enabled: bool,
    #[serde(default)]
    pub dns_monitor_collecting: bool,
}

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("帧长度非法: {0} 字节（上限 {MAX_FRAME_LEN}）")]
    InvalidLength(usize),
    #[error("编码失败: {0}")]
    Encode(serde_json::Error),
    #[error("解码失败: {0}")]
    Decode(serde_json::Error),
}

/// 写出一个帧：4 字节小端长度 + UTF-8 JSON。
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), FrameError> {
    let payload = serde_json::to_vec(value).map_err(FrameError::Encode)?;

    if payload.is_empty() || payload.len() > MAX_FRAME_LEN {
        return Err(FrameError::InvalidLength(payload.len()));
    }

    let len = payload.len() as u32;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// 读入一个帧；超长或空帧直接拒绝，不会为非法长度分配内存。
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, FrameError> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    let len = u32::from_le_bytes(header) as usize;

    if len == 0 || len > MAX_FRAME_LEN {
        return Err(FrameError::InvalidLength(len));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(FrameError::Decode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn request_and_response_roundtrip() {
        let req = ServiceRequest::new(crate::commands::STATUS, serde_json::Value::Null);
        let mut buf = Vec::new();
        write_frame(&mut buf, &req).unwrap();
        assert_eq!(&buf[..4], &(buf.len() as u32 - 4).to_le_bytes());

        let mut cursor = Cursor::new(buf);
        let decoded: ServiceRequest = read_frame(&mut cursor).unwrap();
        assert_eq!(decoded.command, "status");
        assert_eq!(decoded.protocol_version, crate::PROTOCOL_VERSION);

        let resp = ServiceResponse::ok(decoded.id, serde_json::json!({"pong": true}));
        let mut buf = Vec::new();
        write_frame(&mut buf, &resp).unwrap();
        let mut cursor = Cursor::new(buf);
        let decoded: ServiceResponse = read_frame(&mut cursor).unwrap();
        assert!(decoded.ok);
        assert_eq!(decoded.data["pong"], true);
    }

    #[test]
    fn oversized_and_empty_frames_are_rejected() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&((MAX_FRAME_LEN + 1) as u32).to_le_bytes());
        let mut cursor = Cursor::new(buf);
        let err = read_frame::<_, ServiceRequest>(&mut cursor).unwrap_err();
        assert!(matches!(err, FrameError::InvalidLength(_)));

        let mut buf = Vec::new();
        buf.extend_from_slice(&0u32.to_le_bytes());
        let mut cursor = Cursor::new(buf);
        let err = read_frame::<_, ServiceRequest>(&mut cursor).unwrap_err();
        assert!(matches!(err, FrameError::InvalidLength(0)));
    }

    #[test]
    fn malformed_json_reports_decode_error() {
        let payload = b"not-json";
        let mut buf = Vec::new();
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload);
        let mut cursor = Cursor::new(buf);
        let err = read_frame::<_, ServiceRequest>(&mut cursor).unwrap_err();
        assert!(matches!(err, FrameError::Decode(_)));
    }

    #[test]
    fn response_omits_null_fields_on_wire() {
        let resp = ServiceResponse::ok(7, serde_json::json!({}));
        let json = serde_json::to_string(&resp).unwrap();
        assert!(!json.contains("errorCode"));
        assert!(!json.contains("message"));
    }

    #[test]
    fn response_larger_than_64kib_roundtrips() {
        let records: Vec<serde_json::Value> = (0..500)
            .map(|index| {
                serde_json::json!({
                    "timeUnixMs": 1_797_489_638_806_i64 + index,
                    "pid": 19368,
                    "processPath": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                    "processName": "msedge.exe",
                    "queryName": format!("host-{index}.example.com"),
                    "status": "OK",
                    "eventId": 3008
                })
            })
            .collect();
        let response = ServiceResponse::ok(
            11,
            serde_json::json!({
                "records": records,
                "total": 764,
                "collecting": true,
                "retentionDays": 7
            }),
        );
        let payload_bytes = serde_json::to_vec(&response).unwrap();
        assert!(payload_bytes.len() > 64 * 1024);
        assert!(payload_bytes.len() < MAX_FRAME_LEN);

        let mut buf = Vec::new();
        write_frame(&mut buf, &response).unwrap();
        let decoded: ServiceResponse = read_frame(&mut Cursor::new(&buf)).unwrap();
        assert_eq!(decoded.id, 11);
        assert_eq!(decoded.data["records"].as_array().unwrap().len(), 500);
    }

    #[test]
    fn frame_at_exact_maximum_length_is_accepted_and_over_limit_rejected() {
        let payload = "a".repeat(MAX_FRAME_LEN - 2);
        assert_eq!(serde_json::to_vec(&payload).unwrap().len(), MAX_FRAME_LEN);

        let mut buf = Vec::new();
        write_frame(&mut buf, &payload).unwrap();
        assert_eq!(buf.len(), 4 + MAX_FRAME_LEN);
        let decoded: String = read_frame(&mut Cursor::new(&buf)).unwrap();
        assert_eq!(decoded.len(), MAX_FRAME_LEN - 2);

        let too_big = "a".repeat(MAX_FRAME_LEN - 1);
        let mut buf = Vec::new();
        let err = write_frame(&mut buf, &too_big).unwrap_err();
        assert!(matches!(err, FrameError::InvalidLength(len) if len == MAX_FRAME_LEN + 1));
        assert!(buf.is_empty());
    }

    #[test]
    fn request_ids_are_unique_and_with_id_overrides() {
        let first = ServiceRequest::new(crate::commands::PING, serde_json::Value::Null);
        let second = ServiceRequest::new(crate::commands::PING, serde_json::Value::Null);
        assert!(second.id > first.id);
        assert_eq!(second.with_id(42).id, 42);
        assert!(first.auth.is_none());
        assert_eq!(first.protocol_version, crate::PROTOCOL_VERSION);
    }

    #[test]
    fn module_state_strings_and_wire_format_are_stable() {
        let cases = [
            (ModuleState::Stopped, "stopped"),
            (ModuleState::Disabled, "disabled"),
            (ModuleState::Idle, "idle"),
            (ModuleState::Starting, "starting"),
            (ModuleState::Running, "running"),
            (ModuleState::Degraded, "degraded"),
            (ModuleState::Failed, "failed"),
        ];
        for (state, expected) in cases {
            assert_eq!(state.as_str(), expected);
            assert_eq!(
                serde_json::to_string(&state).unwrap(),
                format!("\"{expected}\"")
            );
        }
    }

    #[test]
    fn error_response_carries_code_message_and_null_data() {
        let resp = ServiceResponse::error(9, ErrorCode::VersionMismatch, "bad version");
        assert!(!resp.ok);
        assert_eq!(resp.error_code.as_deref(), Some("version_mismatch"));
        assert_eq!(resp.message.as_deref(), Some("bad version"));
        assert!(resp.data.is_null());
        let wire = serde_json::to_value(&resp).unwrap();
        assert_eq!(wire["id"], 9);
        assert_eq!(wire["ok"], false);
        assert_eq!(wire["errorCode"], "version_mismatch");
        assert_eq!(wire["message"], "bad version");
        assert!(wire["data"].is_null());
    }
}
