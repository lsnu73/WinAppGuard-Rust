//! 原 C# `Resources/app.ico` 图标解析：从嵌入的 ICO 字节中解码 32bpp DIB 为 RGBA，
//! 供窗口图标与系统托盘共用，不依赖运行时外部文件。

use eframe::egui;

/// 由主流程从原 C# 工程复制的图标资源（编译期嵌入）。
pub const ICO_BYTES: &[u8] = include_bytes!("../assets/app.ico");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedIcon {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

impl DecodedIcon {
    pub fn into_egui_icon_data(self) -> egui::IconData {
        egui::IconData {
            rgba: self.rgba,
            width: self.width,
            height: self.height,
        }
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(read_u32(bytes, offset)? as i32)
}

#[derive(Debug, Clone, Copy)]
struct IconEntry {
    width: u32,
    bit_count: u16,
    bytes_in_res: u32,
    image_offset: u32,
}

fn icon_entries(bytes: &[u8]) -> Vec<IconEntry> {
    let mut out = Vec::new();
    let Some(reserved) = read_u16(bytes, 0) else {
        return out;
    };
    let Some(kind) = read_u16(bytes, 2) else {
        return out;
    };
    let Some(count) = read_u16(bytes, 4) else {
        return out;
    };
    if reserved != 0 || kind != 1 {
        return out;
    }
    for index in 0..count as usize {
        let offset = 6 + index * 16;
        let Some(width_byte) = bytes.get(offset).copied() else {
            break;
        };
        let Some(bit_count) = read_u16(bytes, offset + 6) else {
            break;
        };
        let Some(bytes_in_res) = read_u32(bytes, offset + 8) else {
            break;
        };
        let Some(image_offset) = read_u32(bytes, offset + 12) else {
            break;
        };
        let width = if width_byte == 0 {
            256
        } else {
            width_byte as u32
        };
        out.push(IconEntry {
            width,
            bit_count,
            bytes_in_res,
            image_offset,
        });
    }
    out
}

fn decode_entry(bytes: &[u8], entry: IconEntry) -> Result<DecodedIcon, String> {
    let start = entry.image_offset as usize;
    let end = start
        .checked_add(entry.bytes_in_res as usize)
        .ok_or_else(|| "图标偏移溢出".to_string())?;
    let image = bytes
        .get(start..end)
        .ok_or_else(|| "图标图像数据越界".to_string())?;
    if image.len() < 40 {
        return Err("图标 DIB 头不完整".to_string());
    }
    if &image[..4] == b"\x89PNG" {
        return Err("PNG 压缩图标暂不支持".to_string());
    }
    let header_size = read_u32(image, 0).ok_or_else(|| "缺少 DIB 头".to_string())? as usize;
    if header_size < 40 || header_size > image.len() {
        return Err("DIB 头长度非法".to_string());
    }
    let width = read_i32(image, 4)
        .ok_or_else(|| "缺少宽度".to_string())?
        .unsigned_abs();
    let height_field = read_i32(image, 8).ok_or_else(|| "缺少高度".to_string())?;
    let bit_count = read_u16(image, 14).ok_or_else(|| "缺少位深".to_string())?;
    if bit_count != 32 {
        return Err(format!("仅支持 32bpp 图标（实际 {bit_count}）"));
    }
    if width == 0 || width > 512 {
        return Err("图标宽度非法".to_string());
    }
    let height = height_field.unsigned_abs() / 2;
    if height == 0 || height != width {
        return Err("图标高度非法".to_string());
    }
    let top_down = height_field < 0;
    let width_usize = width as usize;
    let height_usize = height as usize;
    let xor_offset = header_size;
    let xor_len = width_usize
        .checked_mul(height_usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "图标尺寸溢出".to_string())?;
    let xor = image
        .get(xor_offset..xor_offset.saturating_add(xor_len))
        .ok_or_else(|| "图标像素数据不完整".to_string())?;

    let mut rgba = vec![0u8; xor_len];
    for y in 0..height_usize {
        let src_y = if top_down { y } else { height_usize - 1 - y };
        for x in 0..width_usize {
            let src = (src_y * width_usize + x) * 4;
            let dst = (y * width_usize + x) * 4;
            let b = xor[src];
            let g = xor[src + 1];
            let r = xor[src + 2];
            let a = xor[src + 3];
            rgba[dst] = r;
            rgba[dst + 1] = g;
            rgba[dst + 2] = b;
            rgba[dst + 3] = a;
        }
    }

    // 兼容旧式图标：若 32bpp 像素的 alpha 全为 0，则用 AND mask 推导透明度。
    let has_alpha = xor.as_chunks::<4>().0.iter().any(|px| px[3] != 0);
    if !has_alpha {
        let mask_offset = xor_offset.saturating_add(xor_len);
        let mask_stride = width_usize.div_ceil(32) * 4;
        let mask_len = mask_stride.saturating_mul(height_usize);
        if let Some(mask) = image.get(mask_offset..mask_offset.saturating_add(mask_len)) {
            for y in 0..height_usize {
                let src_y = if top_down { y } else { height_usize - 1 - y };
                for x in 0..width_usize {
                    let byte = mask[src_y * mask_stride + x / 8];
                    let transparent = (byte >> (7 - (x % 8))) & 1 == 1;
                    let dst = (y * width_usize + x) * 4;
                    rgba[dst + 3] = if transparent { 0 } else { 255 };
                }
            }
        }
    }

    Ok(DecodedIcon {
        rgba,
        width,
        height,
    })
}

/// 精确解码指定边长的 32bpp 图标。
pub fn decode_icon_rgba(size: u32) -> Result<DecodedIcon, String> {
    let entries = icon_entries(ICO_BYTES);
    let entry = entries
        .iter()
        .copied()
        .find(|entry| entry.width == size && entry.bit_count == 32)
        .ok_or_else(|| format!("ICO 中未找到 {size}x{size} 32bpp 图标"))?;
    decode_entry(ICO_BYTES, entry)
}

/// 按优先级尝试多个尺寸，返回第一个成功解码的图标。
pub fn decode_best(sizes: &[u32]) -> Result<DecodedIcon, String> {
    let mut last_error = String::from("ICO 中没有可用图标");
    for size in sizes {
        match decode_icon_rgba(*size) {
            Ok(icon) => return Ok(icon),
            Err(err) => last_error = err,
        }
    }
    Err(last_error)
}

/// 窗口图标：使用 64x64 解码结果（失败时回退到 32x32/48x48）。
pub fn window_icon_data() -> Option<egui::IconData> {
    decode_best(&[64, 32, 48, 16])
        .ok()
        .map(DecodedIcon::into_egui_icon_data)
}

/// 托盘图标：优先 32x32，回退到 16x16。
pub fn tray_icon() -> Result<DecodedIcon, String> {
    decode_best(&[32, 16, 64])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_ico_is_not_empty() {
        assert!(ICO_BYTES.len() > 1000);
        assert_eq!(u16::from_le_bytes([ICO_BYTES[0], ICO_BYTES[1]]), 0);
        assert_eq!(u16::from_le_bytes([ICO_BYTES[2], ICO_BYTES[3]]), 1);
    }

    #[test]
    fn decodes_16_32_64_with_opaque_pixels() {
        for size in [16u32, 32, 64] {
            let icon = decode_icon_rgba(size).expect("decode icon");
            assert_eq!(icon.width, size);
            assert_eq!(icon.height, size);
            assert_eq!(icon.rgba.len(), (size * size * 4) as usize);
            let (pixels, _) = icon.rgba.as_chunks::<4>();
            assert!(
                pixels.iter().any(|px| px[3] == 255),
                "{size} 应包含不透明像素"
            );
            assert!(pixels.iter().any(|px| px[3] > 0));
        }
    }

    #[test]
    fn best_and_window_tray_helpers_work() {
        let tray = tray_icon().expect("tray icon");
        assert_eq!(tray.width, 32);
        let window = window_icon_data().expect("window icon");
        assert_eq!(window.width, 64);
        assert_eq!(window.height, 64);
        assert_eq!(window.rgba.len(), 64 * 64 * 4);
        assert!(decode_icon_rgba(20).is_ok());
        assert!(decode_icon_rgba(999).is_err());
    }
}
