use chrono::{DateTime, Local, TimeZone};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn now_local() -> DateTime<Local> {
    Local::now()
}

/// 生成用于备份文件名的紧凑时间戳（本地时间，毫秒精度）。
pub fn compact_timestamp() -> String {
    now_local().format("%Y%m%d-%H%M%S-%3f").to_string()
}

pub fn local_from_unix_ms(ms: i64) -> DateTime<Local> {
    Local
        .timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(Local::now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_sane() {
        let ms = now_unix_ms();
        assert!(ms > 1_600_000_000_000);
        assert_eq!(compact_timestamp().len(), 19);
    }

    #[test]
    fn unix_ms_converts_back_to_same_instant() {
        for ms in [0, 1_600_000_000_000, 1_700_000_000_123] {
            let local = local_from_unix_ms(ms);
            assert_eq!(local.timestamp_millis(), ms);
        }
    }
}
