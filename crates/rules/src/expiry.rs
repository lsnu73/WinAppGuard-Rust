use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};

const MARKER_PREFIX: &str = "自动解除=";
const ON_BOOT_PREFIX: &str = "重启@";
const TIME_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";
pub const BOOT_TIME_TOLERANCE_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleExpiry {
    #[default]
    Never,
    At {
        expires_unix_ms: i64,
    },
    OnNextBoot {
        boot_unix_ms: i64,
    },
}

impl RuleExpiry {
    pub fn at(expires_unix_ms: i64) -> Self {
        Self::At { expires_unix_ms }
    }

    pub fn at_after(now_unix_ms: i64, seconds: i64) -> Self {
        Self::At {
            expires_unix_ms: now_unix_ms + seconds * 1000,
        }
    }

    pub fn on_next_boot(boot_unix_ms: i64) -> Self {
        Self::OnNextBoot { boot_unix_ms }
    }

    pub fn is_permanent(self) -> bool {
        matches!(self, Self::Never)
    }

    pub fn encode(self) -> String {
        match self {
            Self::Never => String::new(),
            Self::At { expires_unix_ms } => {
                format!("{MARKER_PREFIX}{}", format_utc(expires_unix_ms))
            }
            Self::OnNextBoot { boot_unix_ms } => {
                format!(
                    "{MARKER_PREFIX}{ON_BOOT_PREFIX}{}",
                    format_utc(boot_unix_ms)
                )
            }
        }
    }

    /// 解析描述/导出文件里的到期标记；无法识别时按永久处理，避免误删规则。
    pub fn parse(token: &str) -> Self {
        let Some(index) = token.rfind(MARKER_PREFIX) else {
            return Self::Never;
        };
        let value = token[index + MARKER_PREFIX.len()..].trim();
        if let Some(rest) = value.strip_prefix(ON_BOOT_PREFIX) {
            return parse_utc_ms(rest.trim())
                .map(Self::on_next_boot)
                .unwrap_or(Self::Never);
        }
        parse_utc_ms(value).map(Self::at).unwrap_or(Self::Never)
    }

    pub fn is_expired(
        self,
        now_unix_ms: i64,
        current_boot_unix_ms: i64,
        fresh_logon: bool,
    ) -> bool {
        match self {
            Self::Never => false,
            Self::At { expires_unix_ms } => now_unix_ms >= expires_unix_ms,
            Self::OnNextBoot { boot_unix_ms } => {
                fresh_logon
                    || current_boot_unix_ms.saturating_sub(boot_unix_ms) > BOOT_TIME_TOLERANCE_MS
            }
        }
    }

    pub fn describe_remaining(self, now_unix_ms: i64) -> String {
        match self {
            Self::Never => "永久".to_string(),
            Self::OnNextBoot { .. } => "重启后自动解除".to_string(),
            Self::At { expires_unix_ms } => {
                let remaining_ms = expires_unix_ms - now_unix_ms;
                if remaining_ms <= 0 {
                    return "已到期".to_string();
                }
                let remaining_secs = (remaining_ms + 999) / 1000;
                let hours = remaining_secs / 3600;
                let minutes = (remaining_secs % 3600) / 60;
                if hours > 0 {
                    format!("剩余 {hours} 小时 {minutes} 分钟")
                } else {
                    format!("剩余 {} 分钟", ((remaining_secs + 59) / 60).max(1))
                }
            }
        }
    }

    pub fn describe_schedule(self) -> String {
        match self {
            Self::Never => "永久".to_string(),
            Self::At { expires_unix_ms } => format!(
                "到 {}",
                local_datetime(expires_unix_ms).format("%Y-%m-%d %H:%M")
            ),
            Self::OnNextBoot { .. } => "到下次重启或重新登录".to_string(),
        }
    }
}

fn local_datetime(ms: i64) -> DateTime<chrono::Local> {
    chrono::Local
        .timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(chrono::Local::now)
}

fn format_utc(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(Utc::now)
        .format(TIME_FORMAT)
        .to_string()
}

fn parse_utc_ms(text: &str) -> Option<i64> {
    chrono::NaiveDateTime::parse_from_str(text, TIME_FORMAT)
        .ok()
        .map(|naive| Utc.from_utc_datetime(&naive).timestamp_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_encodes_empty_and_parses_invalid_as_never() {
        assert_eq!(RuleExpiry::Never.encode(), "");
        assert_eq!(RuleExpiry::parse(""), RuleExpiry::Never);
        assert_eq!(RuleExpiry::parse("随便写的"), RuleExpiry::Never);
        assert_eq!(RuleExpiry::parse("自动解除=bad"), RuleExpiry::Never);
        assert!(RuleExpiry::Never.is_permanent());
        assert_eq!(RuleExpiry::Never.describe_remaining(0), "永久");
    }

    #[test]
    fn at_time_roundtrip_and_expiry() {
        let at = RuleExpiry::at(1_700_000_000_000);
        let token = at.encode();
        assert_eq!(token, "自动解除=2023-11-14T22:13:20Z");
        assert_eq!(RuleExpiry::parse(&token), at);
        assert!(!at.is_expired(1_699_999_999_999, 0, false));
        assert!(at.is_expired(1_700_000_000_000, 0, false));
        assert!(at.is_expired(i64::MAX, 0, false));
        assert!(at.describe_remaining(1_700_000_000_000).contains("已到期"));
        assert!(RuleExpiry::at_after(0, 1800)
            .describe_remaining(0)
            .contains("30 分钟"));
        assert!(RuleExpiry::at_after(0, 7200)
            .describe_remaining(0)
            .contains("2 小时"));
    }

    #[test]
    fn next_boot_uses_boot_tolerance_and_fresh_logon() {
        let boot = 1_700_000_000_000;
        let on_boot = RuleExpiry::on_next_boot(boot);
        let token = on_boot.encode();
        assert!(token.starts_with("自动解除=重启@"));
        assert_eq!(RuleExpiry::parse(&token), on_boot);
        assert!(!on_boot.is_expired(boot + 120_000, boot + 120_000, false));
        assert!(on_boot.is_expired(boot + 600_000, boot + 600_000, false));
        assert!(!on_boot.is_expired(boot + 120_000, boot, false));
        assert!(on_boot.is_expired(boot + 120_000, boot + 600_000, false));
        assert!(on_boot.is_expired(boot + 120_000, boot + 120_000, true));
        assert_eq!(on_boot.describe_remaining(0), "重启后自动解除");
    }
}
