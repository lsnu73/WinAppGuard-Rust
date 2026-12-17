use sha2::{Digest, Sha256};
use windows_sys::core::GUID;

/// 本程序固定子层 GUID（沿用原版，发布后不可更改）。
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x6b1f0d2a_8e34_4c77_9f5b_2a7d3c8e1b60);
/// 子层权重：尽量高于系统中其他子层。
pub const SUBLAYER_WEIGHT: u16 = 0xFFFF;

/// 严格模式"阻止全部"（最低权重，白名单在其上方放行）。
pub const WEIGHT_BLOCK_ALL: u64 = 0;
/// 普通允许规则的权重。
pub const WEIGHT_ALLOW: u64 = 0x1000;
/// 普通阻止规则的权重（高于允许）。
pub const WEIGHT_BLOCK: u64 = 0x2000;
/// 程序 + 目标 IP 的允许规则权重（高于普通阻止，用于放行指定目标）。
pub const WEIGHT_ALLOW_TARGET: u64 = 0x3000;

/// 由文本种子生成确定性过滤器 key：小写 UTF-8 的 SHA-256 前 16 字节。
/// 字节序与原版 .NET `new Guid(byte[16])` 一致（data1/data2/data3 小端）。
pub fn build_filter_key(seed: &str) -> GUID {
    let mut hasher = Sha256::new();
    hasher.update(seed.to_lowercase().as_bytes());
    let digest = hasher.finalize();
    let b = &digest[..16];
    GUID {
        data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        data2: u16::from_le_bytes([b[4], b[5]]),
        data3: u16::from_le_bytes([b[6], b[7]]),
        data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
    }
}

pub fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

pub fn guid_is_zero(g: &GUID) -> bool {
    g.data1 == 0 && g.data2 == 0 && g.data3 == 0 && g.data4 == [0; 8]
}

/// 小写、无花括号的 GUID 文本（与 .NET Guid.ToString() 一致）。
pub fn format_guid(g: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
}

pub fn format_guid_braced(g: &GUID) -> String {
    format!("{{{}}}", format_guid(g))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_sublayer_key_text() {
        assert_eq!(
            format_guid(&SUBLAYER_KEY),
            "6b1f0d2a-8e34-4c77-9f5b-2a7d3c8e1b60"
        );
        assert_eq!(
            format_guid_braced(&SUBLAYER_KEY),
            "{6b1f0d2a-8e34-4c77-9f5b-2a7d3c8e1b60}"
        );
        assert!(guid_is_zero(&GUID::from_u128(0)));
        assert!(!guid_is_zero(&SUBLAYER_KEY));
    }

    #[test]
    fn filter_key_is_deterministic_and_case_insensitive() {
        let a = build_filter_key("NewProgram|C:\\Tools\\App.exe|V4");
        let b = build_filter_key("newprogram|c:\\tools\\app.exe|v4");
        let c = build_filter_key("newprogram|c:\\tools\\other.exe|v4");
        assert!(guid_eq(&a, &b));
        assert!(!guid_eq(&a, &c));
        // 同一种子跨调用保持稳定
        assert_eq!(
            format_guid(&a),
            format_guid(&build_filter_key("NewProgram|C:\\Tools\\App.exe|V4"))
        );
    }

    #[test]
    fn filter_key_matches_dotnet_guid_byte_layout() {
        // "ping" 的 SHA-256 前 16 字节：
        // 2c 4d 18 5a 82 3f 6b 8a 0f 7e 3d 5c 1b 2a 9c 4d（仅用于验证布局）
        let key = build_filter_key("ping");
        let hash = Sha256::digest(b"ping");
        assert_eq!(
            key.data1,
            u32::from_le_bytes(hash[0..4].try_into().unwrap())
        );
        assert_eq!(
            key.data2,
            u16::from_le_bytes(hash[4..6].try_into().unwrap())
        );
        assert_eq!(
            key.data3,
            u16::from_le_bytes(hash[6..8].try_into().unwrap())
        );
        assert_eq!(key.data4, hash[8..16]);
    }
}
