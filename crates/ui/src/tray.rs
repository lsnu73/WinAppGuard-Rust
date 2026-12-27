//! 系统托盘图标与菜单：显示主界面 / 退出（退出不删除防火墙规则）。

use crate::i18n::Lang;
use crate::icon;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    RunAsAdmin,
    Quit,
}

pub fn tray_privilege_label(elevated: bool, lang: Lang) -> &'static str {
    if elevated {
        lang.pick("当前权限：管理员", "Current privilege: Administrator")
    } else {
        lang.pick("当前权限：普通用户", "Current privilege: Standard user")
    }
}

pub struct TrayHandle {
    icon: TrayIcon,
    show_id: MenuId,
    run_as_admin_id: Option<MenuId>,
    quit_id: MenuId,
}

impl TrayHandle {
    pub fn try_build(lang: Lang, elevated: bool) -> Option<Self> {
        let menu = Menu::new();
        let show = MenuItem::with_id(
            "wag-show",
            lang.pick("显示主界面", "Show WinAppGuard"),
            true,
            None,
        );
        let privilege = MenuItem::with_id(
            "wag-privilege",
            tray_privilege_label(elevated, lang),
            false,
            None,
        );
        let run_as_admin = (!elevated).then(|| {
            MenuItem::with_id(
                "wag-run-as-admin",
                lang.pick("以管理员身份运行", "Run as administrator"),
                true,
                None,
            )
        });
        let quit = MenuItem::with_id("wag-quit", lang.pick("退出", "Quit"), true, None);
        let mut items: Vec<&dyn tray_icon::menu::IsMenuItem> = vec![&show, &privilege];
        if let Some(item) = &run_as_admin {
            items.push(item);
        }
        items.push(&quit);
        menu.append_items(&items).ok()?;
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
            run_as_admin_id: run_as_admin.map(|item| item.id().clone()),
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
            } else if self.run_as_admin_id.as_ref() == Some(&event.id) {
                actions.push(TrayAction::RunAsAdmin);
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
    fn privilege_label_distinguishes_admin_and_standard_user() {
        assert!(tray_privilege_label(true, Lang::Zh).contains("管理员"));
        assert!(tray_privilege_label(false, Lang::Zh).contains("普通用户"));
        assert!(tray_privilege_label(true, Lang::En).contains("Administrator"));
        assert!(tray_privilege_label(false, Lang::En).contains("Standard user"));
    }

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
