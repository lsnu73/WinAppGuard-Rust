use eframe::egui;
use std::sync::Arc;

const FONT_CANDIDATES: &[&str] = &[
    r"C:\Windows\Fonts\msyh.ttc",
    r"C:\Windows\Fonts\msyh.ttf",
    r"C:\Windows\Fonts\simhei.ttf",
    r"C:\Windows\Fonts\simsun.ttc",
];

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

pub fn apply(ctx: &egui::Context, dark: bool) {
    ctx.set_theme(if dark {
        egui::ThemePreference::Dark
    } else {
        egui::ThemePreference::Light
    });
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
    fn install_fonts_and_theme_switch_are_safe_without_window() {
        let ctx = egui::Context::default();
        install_fonts(&ctx);
        apply(&ctx, true);
        apply(&ctx, false);
    }
}
