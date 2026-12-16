use serde::{Deserialize, Serialize};
use std::fmt;

/// 协议层错误码。字符串形式保持稳定，供 CLI `--json` 与界面显示使用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    VersionMismatch,
    Unauthorized,
    Forbidden,
    NotElevated,
    UnknownCommand,
    NotFound,
    Conflict,
    Unsupported,
    Internal,
    Timeout,
    Offline,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::VersionMismatch => "version_mismatch",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotElevated => "not_elevated",
            Self::UnknownCommand => "unknown_command",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Unsupported => "unsupported",
            Self::Internal => "internal",
            Self::Timeout => "timeout",
            Self::Offline => "offline",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_strings_are_stable() {
        assert_eq!(ErrorCode::VersionMismatch.as_str(), "version_mismatch");
        assert_eq!(ErrorCode::NotElevated.as_str(), "not_elevated");
        assert_eq!(
            serde_json::to_string(&ErrorCode::NotFound).unwrap(),
            "\"not_found\""
        );
        assert_eq!(ErrorCode::Offline.to_string(), "offline");
    }
}
