//! 系统托盘图标与菜单：显示主界面 / 退出（退出不删除防火墙规则）。

use crate::i18n::Lang;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    Quit,
}

pub struct TrayHandle {
    icon: TrayIcon,
    show_id: MenuId,
    quit_id: MenuId,
}

impl TrayHandle {
    pub fn try_build(lang: Lang) -> Option<Self> {
        let menu = Menu::new();
        let show = MenuItem::with_id(
            "wag-show",
            lang.pick("显示主界面", "Show WinAppGuard"),
            true,
            None,
        );
        let quit = MenuItem::with_id("wag-quit", lang.pick("退出", "Quit"), true, None);
        menu.append_items(&[&show, &quit]).ok()?;
        let icon = Icon::from_rgba(icon_rgba(), 16, 16).ok()?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("WinAppGuard")
            .with_icon(icon)
            .build()
            .ok()?;
        Some(Self {
            icon: tray,
            show_id: show.id().clone(),
            quit_id: quit.id().clone(),
        })
    }

    /// 更新托盘悬停提示（用于新程序联网提醒等非侵入式提示）。
    pub fn set_tooltip(&self, text: &str) {
        let _ = self.icon.set_tooltip(Some(text));
    }

    pub fn poll(&self) -> Vec<TrayAction> {
        let mut actions = Vec::new();
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == self.show_id {
                actions.push(TrayAction::ShowWindow);
            } else if event.id == self.quit_id {
                actions.push(TrayAction::Quit);
            }
        }
        while let Ok(event) = TrayIconEvent::receiver().try_recv() {
            match event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => actions.push(TrayAction::ShowWindow),
                _ => {}
            }
        }
        actions
    }
}

/// 16x16 蓝色盾牌图标：中心亮蓝、边缘深蓝、透明边角。
fn icon_rgba() -> Vec<u8> {
    let mut data = Vec::with_capacity(16 * 16 * 4);
    for y in 0..16i32 {
        for x in 0..16i32 {
            let dx = (x - 7).abs();
            let dy = (y - 7).abs();
            let inside = dx + dy <= 12 && !(y < 3 && dx > 4) && !(y > 13 && dx > 2);
            if inside {
                let edge = dx + dy >= 10;
                let (r, g, b) = if edge { (18, 85, 160) } else { (52, 152, 219) };
                data.extend_from_slice(&[r, g, b, 255]);
            } else {
                data.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_has_rgba_dimensions() {
        let rgba = icon_rgba();
        assert_eq!(rgba.len(), 16 * 16 * 4);
        let (pixels, _) = rgba.as_chunks::<4>();
        assert!(pixels.iter().any(|px| px[3] == 255));
        assert!(pixels.iter().any(|px| px[3] == 0));
    }
}
