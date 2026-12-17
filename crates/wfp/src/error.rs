use std::fmt;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SUCCESS, FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND,
    FWP_E_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND,
};

#[derive(Debug)]
pub enum WfpError {
    AccessDenied {
        context: String,
    },
    NotFound {
        context: String,
    },
    AlreadyExists {
        context: String,
    },
    Api {
        op: &'static str,
        code: u32,
        message: String,
    },
    InvalidFilter(String),
    InvalidProgramPath(String),
    ProtectedProcess(String),
    DynamicSessionPersistentObject(&'static str),
}

impl std::error::Error for WfpError {}

pub type WfpResult<T> = Result<T, WfpError>;

pub fn describe_error_code(code: u32) -> String {
    match code {
        ERROR_SUCCESS => "ERROR_SUCCESS".to_string(),
        ERROR_ACCESS_DENIED => "ERROR_ACCESS_DENIED（需要管理员权限）".to_string(),
        0x8032_0009 => "FWP_E_ALREADY_EXISTS".to_string(),
        0x8032_0008 => "FWP_E_NOT_FOUND".to_string(),
        0x8032_0003 => "FWP_E_FILTER_NOT_FOUND".to_string(),
        0x8032_0007 => "FWP_E_SUBLAYER_NOT_FOUND".to_string(),
        0x8032_000A => "FWP_E_IN_USE（仍有过滤器引用该子层）".to_string(),
        0x8032_0013 => "FWP_E_NET_EVENTS_DISABLED（网络诊断事件收集未启用）".to_string(),
        0x8032_0016 => "FWP_E_INCOMPATIBLE_TXN（持久/非持久生存期不兼容）".to_string(),
        0x8032_0023 => "FWP_E_NULL_DISPLAY_NAME".to_string(),
        other => format!("未知错误 0x{other:08X}"),
    }
}

pub fn map_error(op: &'static str, code: u32) -> WfpError {
    if code == ERROR_ACCESS_DENIED {
        return WfpError::AccessDenied {
            context: op.to_string(),
        };
    }
    if code == FWP_E_ALREADY_EXISTS as u32 {
        return WfpError::AlreadyExists {
            context: op.to_string(),
        };
    }
    if code == FWP_E_NOT_FOUND as u32
        || code == FWP_E_FILTER_NOT_FOUND as u32
        || code == FWP_E_SUBLAYER_NOT_FOUND as u32
    {
        return WfpError::NotFound {
            context: op.to_string(),
        };
    }
    WfpError::Api {
        op,
        code,
        message: describe_error_code(code),
    }
}

impl WfpError {
    pub fn is_access_denied(&self) -> bool {
        matches!(self, WfpError::AccessDenied { .. })
    }
}

impl fmt::Display for WfpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WfpError::AccessDenied { context } => {
                write!(
                    f,
                    "WFP 访问被拒绝（需要管理员或 LocalSystem 权限）[{context}]"
                )
            }
            WfpError::NotFound { context } => write!(f, "WFP 对象不存在 [{context}]"),
            WfpError::AlreadyExists { context } => write!(f, "WFP 对象已存在 [{context}]"),
            WfpError::Api { op, code, message } => {
                write!(f, "WFP 调用失败 [{op}] 错误码 0x{code:08X}: {message}")
            }
            WfpError::InvalidFilter(msg) => write!(f, "无效的过滤器规格: {msg}"),
            WfpError::InvalidProgramPath(msg) => write!(f, "无效的程序路径: {msg}"),
            WfpError::ProtectedProcess(msg) => write!(f, "受保护进程不允许被阻止: {msg}"),
            WfpError::DynamicSessionPersistentObject(what) => {
                write!(f, "动态会话中不允许创建持久化 WFP 对象: {what}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_known_codes() {
        assert!(matches!(
            map_error("op", ERROR_ACCESS_DENIED),
            WfpError::AccessDenied { .. }
        ));
        assert!(matches!(
            map_error("op", FWP_E_ALREADY_EXISTS as u32),
            WfpError::AlreadyExists { .. }
        ));
        assert!(matches!(
            map_error("op", FWP_E_FILTER_NOT_FOUND as u32),
            WfpError::NotFound { .. }
        ));
        match map_error("op", 0x8032_0016) {
            WfpError::Api { code, message, .. } => {
                assert_eq!(code, 0x8032_0016);
                assert!(message.contains("FWP_E_INCOMPATIBLE_TXN"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn maps_not_found_variants_and_unknown_api_errors() {
        for code in [
            FWP_E_NOT_FOUND as u32,
            FWP_E_FILTER_NOT_FOUND as u32,
            FWP_E_SUBLAYER_NOT_FOUND as u32,
        ] {
            assert!(matches!(map_error("op", code), WfpError::NotFound { .. }));
        }
        let err = map_error("custom_op", 0x1234_5678);
        match &err {
            WfpError::Api { op, code, message } => {
                assert_eq!(*op, "custom_op");
                assert_eq!(*code, 0x1234_5678);
                assert!(message.contains("0x12345678"));
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert!(!err.is_access_denied());
        assert!(map_error("op", ERROR_ACCESS_DENIED).is_access_denied());
        assert_eq!(describe_error_code(ERROR_SUCCESS), "ERROR_SUCCESS");
    }

    #[test]
    fn display_messages_include_context() {
        let cases = [
            WfpError::AccessDenied {
                context: "ctx-a".to_string(),
            },
            WfpError::NotFound {
                context: "ctx-n".to_string(),
            },
            WfpError::AlreadyExists {
                context: "ctx-e".to_string(),
            },
            WfpError::InvalidFilter("bad".to_string()),
            WfpError::InvalidProgramPath("bad-path".to_string()),
            WfpError::ProtectedProcess("lsass".to_string()),
            WfpError::DynamicSessionPersistentObject("filter"),
        ];
        for err in cases {
            let text = err.to_string();
            assert!(!text.is_empty(), "empty display for {err:?}");
        }
        assert!(WfpError::AccessDenied {
            context: "ctx-a".to_string()
        }
        .to_string()
        .contains("ctx-a"));
        assert!(WfpError::DynamicSessionPersistentObject("filter")
            .to_string()
            .contains("filter"));
    }
}
