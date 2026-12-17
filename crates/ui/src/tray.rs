//! 系统托盘图标与菜单：显示主界面 / 退出（退出不删除防火墙规则）。

use crate::i18n::Lang;
use crate::icon;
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
        let decoded = icon::tray_icon().ok()?;
        let icon = Icon::from_rgba(decoded.rgba, decoded.width, decoded.height).ok()?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_icon_decodes_from_embedded_ico() {
        let decoded = icon::tray_icon().expect("decode tray icon");
        assert_eq!(decoded.width, 32);
        assert_eq!(decoded.height, 32);
        assert_eq!(decoded.rgba.len(), 32 * 32 * 4);
        let (pixels, _) = decoded.rgba.as_chunks::<4>();
        assert!(pixels.iter().any(|px| px[3] > 0));
    }
}
