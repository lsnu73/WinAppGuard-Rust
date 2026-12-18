use eframe::egui;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const FONT_CANDIDATES: &[&str] = &[
    r"C:\Windows\Fonts\msyh.ttc",
    r"C:\Windows\Fonts\msyh.ttf",
    r"C:\Windows\Fonts\simhei.ttf",
    r"C:\Windows\Fonts\simsun.ttc",
];

const BOLD_FONT_CANDIDATES: &[&str] = &[
    r"C:\Windows\Fonts\msyhbd.ttc",
    r"C:\Windows\Fonts\msyhbd.ttf",
];

/// 标题用粗体字族；字体缺失时回退到常规字体族，不会显示缺字。
pub fn bold_family() -> egui::FontFamily {
    egui::FontFamily::Name("wag-bold".into())
}

/// 主题模式：跟随系统 / 浅色（白色）/ 深色（黑色）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    Auto,
    Light,
    Dark,
}

/// 按优先级选择可用的中文字体文件。
pub fn preferred_font_path() -> Option<&'static str> {
    FONT_CANDIDATES
        .iter()
        .copied()
        .find(|path| std::path::Path::new(path).is_file())
}

/// 构建全局字体：微软雅黑置顶作为主字体（不再使用默认细体拉丁字体），
/// 粗体字重 `msyhbd` 作为标题专用字族 `wag-bold`。
pub fn font_definitions() -> Option<egui::FontDefinitions> {
    let path = preferred_font_path()?;
    let bytes = std::fs::read(path).ok()?;

    let mut fonts = egui::FontDefinitions::default();
    let font_name = "wag-cjk".to_string();
    fonts.font_data.insert(
        font_name.clone(),
        Arc::new(egui::FontData::from_owned(bytes)),
    );
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts
            .families
            .entry(family)
            .or_default()
            .insert(0, font_name.clone());
    }
    let mut bold_chain = Vec::new();
    for bold_path in BOLD_FONT_CANDIDATES.iter().copied() {
        if !std::path::Path::new(bold_path).is_file() {
            continue;
        }
        if let Ok(bold_bytes) = std::fs::read(bold_path) {
            let bold_name = "wag-cjk-bold".to_string();
            fonts.font_data.insert(
                bold_name.clone(),
                Arc::new(egui::FontData::from_owned(bold_bytes)),
            );
            bold_chain.push(bold_name);
            break;
        }
    }
    if let Some(regular) = fonts.families.get(&egui::FontFamily::Proportional) {
        bold_chain.extend(regular.iter().cloned());
    }
    if !bold_chain.is_empty() {
        fonts
            .families
            .insert(egui::FontFamily::Name("wag-bold".into()), bold_chain);
    }
    Some(fonts)
}

/// 安装微软雅黑作为全局主字体与回退字体；字体缺失时保持 egui 默认字体。
pub fn install_fonts(ctx: &egui::Context) {
    if let Some(fonts) = font_definitions() {
        ctx.set_fonts(fonts);
    }
}

/// 读取当前用户系统主题：`AppsUseLightTheme` DWORD，1=浅色、0=深色。
/// 读取失败时安全回退为浅色（白色）。
pub fn system_prefers_dark() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::System::Registry::{
            RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD,
        };

        let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let value_name: Vec<u16> = "AppsUseLightTheme"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut data: u32 = 1;
        let mut size = std::mem::size_of::<u32>() as u32;
        let mut value_type: u32 = 0;
        // SAFETY: 两个 UTF-16 字符串以 NUL 结尾且在调用期间存活；
        // 输出缓冲区指向局部 u32，大小与传入的 size 一致。
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                value_name.as_ptr(),
                RRF_RT_REG_DWORD,
                &mut value_type,
                &mut data as *mut u32 as *mut c_void,
                &mut size,
            )
        };
        status == 0 && data == 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 纯函数：根据主题模式与当前系统深浅色解析最终是否使用深色。
pub fn resolve_dark(mode: ThemeMode, system_dark: bool) -> bool {
    match mode {
        ThemeMode::Auto => system_dark,
        ThemeMode::Light => false,
        ThemeMode::Dark => true,
    }
}

/// 应用解析后的深浅色：视觉令牌统一由 `design::install` 写入。
pub fn apply_resolved(ctx: &egui::Context, dark: bool) {
    let preference = if dark {
        egui::ThemePreference::Dark
    } else {
        egui::ThemePreference::Light
    };
    ctx.set_theme(preference);
    crate::design::install(ctx, dark);
}

/// 按主题模式应用：Auto 读取系统主题后解析。
pub fn apply(ctx: &egui::Context, mode: ThemeMode) {
    let dark = resolve_dark(mode, system_prefers_dark());
    apply_resolved(ctx, dark);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferred_font_path_points_to_existing_file() {
        if let Some(path) = preferred_font_path() {
            assert!(std::path::Path::new(path).is_file(), "{path} 应存在");
        }
    }

    #[test]
    fn font_definitions_put_microsoft_yahei_first() {
        assert_eq!(FONT_CANDIDATES[0], r"C:\Windows\Fonts\msyh.ttc");
        if let Some(fonts) = font_definitions() {
            assert_eq!(fonts.families[&egui::FontFamily::Proportional][0], "wag-cjk");
            assert_eq!(fonts.families[&egui::FontFamily::Monospace][0], "wag-cjk");
            let bold_family = egui::FontFamily::Name("wag-bold".into());
            let bold = &fonts.families[&bold_family];
            assert!(bold[0] == "wag-cjk-bold" || bold[0] == "wag-cjk");
        }
    }

    #[test]
    fn resolve_dark_covers_all_modes() {
        assert!(resolve_dark(ThemeMode::Auto, true));
        assert!(!resolve_dark(ThemeMode::Auto, false));
        assert!(!resolve_dark(ThemeMode::Light, true));
        assert!(!resolve_dark(ThemeMode::Light, false));
        assert!(resolve_dark(ThemeMode::Dark, true));
        assert!(resolve_dark(ThemeMode::Dark, false));
        assert_eq!(ThemeMode::default(), ThemeMode::Auto);
    }

    #[test]
    fn theme_mode_serde_is_snake_case() {
        assert_eq!(serde_json::to_string(&ThemeMode::Auto).unwrap(), "\"auto\"");
        assert_eq!(
            serde_json::to_string(&ThemeMode::Light).unwrap(),
            "\"light\""
        );
        assert_eq!(serde_json::to_string(&ThemeMode::Dark).unwrap(), "\"dark\"");
        let parsed: ThemeMode = serde_json::from_str("\"dark\"").unwrap();
        assert_eq!(parsed, ThemeMode::Dark);
        assert_eq!(
            serde_json::from_str::<ThemeMode>("\"auto\"").unwrap(),
            ThemeMode::Auto
        );
    }

    #[test]
    fn system_theme_probe_is_safe() {
        let _ = system_prefers_dark();
    }

    #[test]
    fn install_fonts_and_theme_modes_are_safe_without_window() {
        let ctx = egui::Context::default();
        install_fonts(&ctx);
        apply_resolved(&ctx, true);
        apply_resolved(&ctx, false);
        apply(&ctx, ThemeMode::Auto);
        apply(&ctx, ThemeMode::Light);
        apply(&ctx, ThemeMode::Dark);
        assert_eq!(
            ctx.style_of(egui::Theme::Light).visuals.panel_fill,
            crate::design::LIGHT.canvas
        );
        assert_eq!(
            ctx.style_of(egui::Theme::Dark).visuals.panel_fill,
            crate::design::DARK.canvas
        );
    }
}
