use eframe::egui;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const FONT_CANDIDATES: &[&str] = &[
    r"C:\Windows\Fonts\msyh.ttc",
    r"C:\Windows\Fonts\msyh.ttf",
    r"C:\Windows\Fonts\simhei.ttf",
    r"C:\Windows\Fonts\simsun.ttc",
];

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

/// 安装中文字体作为 Proportional / Monospace 的回退字体，保留默认拉丁字形。
pub fn install_fonts(ctx: &egui::Context) {
    let Some(path) = preferred_font_path() else {
        return;
    };
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };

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
            .push(font_name.clone());
    }
    ctx.set_fonts(fonts);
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

/// 浅色主题视觉：白色/近白底，保持可读对比。
pub fn light_visuals() -> egui::Visuals {
    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = egui::Color32::WHITE;
    visuals.window_fill = egui::Color32::from_rgb(0xfa, 0xfa, 0xfa);
    visuals.extreme_bg_color = egui::Color32::from_rgb(0xf2, 0xf2, 0xf2);
    visuals.faint_bg_color = egui::Color32::from_rgb(0xf6, 0xf6, 0xf6);
    visuals
}

/// 应用解析后的深浅色。
pub fn apply_resolved(ctx: &egui::Context, dark: bool) {
    let (preference, theme, visuals) = if dark {
        (
            egui::ThemePreference::Dark,
            egui::Theme::Dark,
            egui::Visuals::dark(),
        )
    } else {
        (
            egui::ThemePreference::Light,
            egui::Theme::Light,
            light_visuals(),
        )
    };
    ctx.set_theme(preference);
    ctx.set_visuals_of(theme, visuals);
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
        assert_eq!(light_visuals().panel_fill, egui::Color32::WHITE);
        assert_eq!(
            ctx.style_of(egui::Theme::Light).visuals.panel_fill,
            egui::Color32::WHITE
        );
    }
}
