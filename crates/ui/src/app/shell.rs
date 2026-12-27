use super::*;
use crate::design::ResponseTooltipExt as _;

pub(crate) fn toast_expired(created_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(created_ms) >= TOAST_DURATION_MS
}

pub(crate) fn service_status_popup(ui: &mut egui::Ui, payload: &StatusPayload, lang: Lang) {
    use crate::design;
    ui.style_mut().interaction.selectable_labels = true;
    ui.set_max_width(520.0);
    let total = payload.modules.len();
    let running = payload
        .modules
        .iter()
        .filter(|m| m.state == ModuleState::Running)
        .count();
    let failed = payload
        .modules
        .iter()
        .filter(|m| m.state == ModuleState::Failed)
        .count();
    ui.label(design::title(lang.pick("服务在线", "Service online")));
    ui.label(
        design::muted(format!(
            "{} · {} · {}",
            status_uptime_text(payload.uptime_ms, lang),
            status_rule_counts_text(payload.allow_rule_count, lang),
            status_modules_text(running, total, failed, lang)
        ))
        .color(design::pal(ui).text3),
    );
    ui.add_space(6.0);
    if payload.modules.is_empty() {
        ui.label(design::muted(lang.pick(
            "暂无模块状态。",
            "No module status yet.",
        )));
        return;
    }
    egui::ScrollArea::vertical()
        .id_salt("wag_status_modules_tooltip_scroll")
        .max_height(380.0)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            egui::Grid::new("wag_status_modules_tooltip_grid")
                .num_columns(3)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    for module in &payload.modules {
                        ui.label(design::label(module_display_name(&module.name, lang)));
                        let tone = match module.state {
                            ModuleState::Running => design::Tone::Ok,
                            ModuleState::Failed => design::Tone::Bad,
                            ModuleState::Degraded => design::Tone::Warn,
                            _ => design::Tone::Mute,
                        };
                        design::chip(ui, module_state_text(module.state, lang), tone);
                        let detail = module_detail_text(&module.detail);
                        let detail = if detail.trim().is_empty() {
                            "-"
                        } else {
                            detail.as_str()
                        };
                        ui.add(egui::Label::new(design::muted(detail)).wrap());
                        ui.end_row();
                    }
                });
        });
}

pub(crate) fn toast_card(ui: &mut egui::Ui, toast: &Toast, p: &crate::design::Palette) -> bool {
    let (fill, stroke, fg) = if toast.success {
        (p.ok_bg, p.ok_border, p.ok)
    } else {
        (p.bad_bg, p.bad_border, p.bad)
    };
    let mut dismissed = false;
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, stroke))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(egui::RichText::new("×").color(fg))
                                .frame(false)
                                .min_size(egui::Vec2::new(20.0, 20.0)),
                        )
                        .clicked()
                    {
                        dismissed = true;
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                crate::design::muted(toast.message.clone()).color(fg),
                            )
                            .wrap(),
                        );
                    });
                });
            });
        });
    dismissed
}

impl WagApp {
    pub(crate) fn status_bar(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut start_service_requested = false;
        crate::design::bar_frame(ui, true, |ui| {
            ui.horizontal(|ui| {
                ui.set_min_height(32.0);
                ui.spacing_mut().item_spacing.x = 12.0;
                match &self.service {
                    ServiceState::Online(payload) => {
                        let online_chip = crate::design::chip(
                            ui,
                            self.t(Text::StatusOnline),
                            crate::design::Tone::Ok,
                        )
                        .interact(egui::Sense::click());
                        if online_chip.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        let popup_id = ui.make_persistent_id("wag_service_status_popup");
                        let _ = egui::Popup::from_toggle_button_response(&online_chip)
                            .id(popup_id)
                            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
                            .align(egui::RectAlign::TOP_START)
                            .gap(6.0)
                            .show(|ui| {
                                service_status_popup(ui, payload, lang);
                            });
                        ui.separator();
                        ui.label(crate::design::muted(status_uptime_text(
                            payload.uptime_ms,
                            lang,
                        )));
                        ui.separator();
                        ui.label(crate::design::muted(status_rule_counts_text(
                            payload.allow_rule_count,
                            lang,
                        )));
                        if payload.strict_mode_active {
                            ui.separator();
                            let text = if payload.strict_mode_lockdown_active {
                                format!(
                                    "{}({})",
                                    lang.pick("严格模式·锁网", "Strict·Lockdown"),
                                    format_seconds(payload.strict_mode_lockdown_remaining_seconds)
                                )
                            } else {
                                lang.pick("严格模式", "Strict mode").to_string()
                            };
                            crate::design::chip(ui, &text, crate::design::Tone::Warn);
                        }
                    }
                    ServiceState::Offline(err) => {
                        let offline_chip = crate::design::chip(
                            ui,
                            self.t(Text::StatusOffline),
                            crate::design::Tone::Bad,
                        )
                        .interact(egui::Sense::click())
                        .hover_tip(service_offline_help(lang));
                        if offline_chip.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        let popup_id = ui.make_persistent_id("wag_service_offline_popup");
                        let _ = egui::Popup::from_toggle_button_response(&offline_chip)
                            .id(popup_id)
                            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
                            .align(egui::RectAlign::TOP_START)
                            .gap(6.0)
                            .show(|ui| {
                                ui.style_mut().interaction.selectable_labels = true;
                                ui.set_max_width(460.0);
                                ui.label(crate::design::title(
                                    lang.pick("服务离线", "Service offline"),
                                ));
                                ui.add(
                                    egui::Label::new(crate::design::muted(err.clone()))
                                        .wrap(),
                                );
                                ui.add_space(6.0);
                                ui.add(
                                    egui::Label::new(crate::design::label(service_offline_help(
                                        lang,
                                    )))
                                    .wrap(),
                                );
                                ui.add_space(8.0);
                                if ui
                                    .add_enabled_ui(!self.op_in_flight, |ui| {
                                        crate::design::primary_button(
                                            ui,
                                            lang.pick("启动服务", "Start service"),
                                        )
                                    })
                                    .inner
                                    .clicked()
                                {
                                    start_service_requested = true;
                                }
                            });
                        ui.separator();
                        if ui
                            .add_enabled_ui(!self.op_in_flight, |ui| {
                                crate::design::button(
                                    ui,
                                    lang.pick("启动服务", "Start service"),
                                )
                            })
                            .inner
                            .hover_tip(service_offline_help(lang))
                            .clicked()
                        {
                            start_service_requested = true;
                        }
                    }
                    ServiceState::Connecting => {
                        crate::design::chip(ui, self.t(Text::StatusConnecting), crate::design::Tone::Warn);
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let refresh_label = self.t(Text::Refresh);
                    let auto_label = self.t(Text::AutoRefresh);
                    if crate::design::button(ui, refresh_label).clicked() {
                        let now = self.now_ms();
                        self.request_manual_refresh(now);
                    }
                    let mut auto = self.scheduler.auto_refresh();
                    if ui.checkbox(&mut auto, auto_label).changed() {
                        self.scheduler.set_auto_refresh(auto);
                    }
                });
            });
        });
        if start_service_requested {
            self.spawn_start_service();
        }
    }

    pub(crate) fn exit_prompt_modal(&mut self, ctx: &egui::Context) {
        self.close_choice_modal(ctx);
        self.close_confirm_modal(ctx);
    }

    pub(crate) fn privilege_advice_modal(&mut self, ctx: &egui::Context) {
        if !self.privilege_advice_open {
            return;
        }
        if protected::is_current_process_elevated() || self.protected_info.configured {
            self.privilege_advice_open = false;
            return;
        }
        let lang = self.lang;
        let p = crate::design::palette(ctx.global_style().visuals.dark_mode);
        let mut restart_as_admin = false;
        let mut enable_protected = false;
        let mut dismiss = false;
        let modal = egui::Modal::new(egui::Id::unique("wag_privilege_advice"))
            .backdrop_color(egui::Color32::from_black_alpha(110))
            .frame(
                egui::Frame::new()
                    .fill(p.panel)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .inner_margin(egui::Margin::same(16))
                    .corner_radius(egui::CornerRadius::same(6)),
            )
            .show(ctx, |ui| {
                ui.set_width(480.0);
                ui.label(crate::design::title(lang.pick(
                    "以普通用户身份运行",
                    "Running as a standard user",
                )));
                ui.add_space(8.0);
                ui.add(
                    egui::Label::new(crate::design::label(lang.pick(
                        "当前以普通用户身份运行，且尚未开启受保护模式。执行规则、设置等写操作时可能延迟较大，并临时弹出管理员授权窗口。",
                        "You are running as a standard user without protected mode. Write operations such as rules and settings may be slow and temporarily show an administrator authorization window.",
                    )))
                    .wrap(),
                );
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(crate::design::muted(lang.pick(
                        "可以以管理员身份重新启动，或开启受保护模式（一次管理员授权后由当前账户签名请求，无需每次提权）。也可以直接继续使用，本提示不是强制性的。",
                        "You can restart as administrator, or enable protected mode (one administrator authorization, then requests are signed by your account without repeated elevation). You may also continue as-is; this prompt is not mandatory.",
                    )))
                    .wrap(),
                );
                ui.add_space(12.0);
                let footer_width = ui.available_width();
                ui.allocate_ui_with_layout(
                    egui::vec2(footer_width, 28.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        if crate::design::primary_button(
                            ui,
                            lang.pick("以管理员身份重新启动", "Restart as administrator"),
                        )
                        .clicked()
                        {
                            restart_as_admin = true;
                        }
                        if crate::design::button(
                            ui,
                            lang.pick("开启受保护模式", "Enable protected mode"),
                        )
                        .clicked()
                        {
                            enable_protected = true;
                        }
                        if crate::design::button(
                            ui,
                            lang.pick("继续以普通用户使用", "Continue as standard user"),
                        )
                        .clicked()
                        {
                            dismiss = true;
                        }
                    },
                );
            });
        if restart_as_admin {
            self.privilege_advice_open = false;
            self.begin_run_as_admin();
        } else if enable_protected {
            self.privilege_advice_open = false;
            self.spawn_enable_protected_mode();
        } else if dismiss || modal.should_close() {
            self.privilege_advice_open = false;
        }
    }

    fn close_choice_modal(&mut self, ctx: &egui::Context) {
        if !self.close_choice_open {
            return;
        }
        let lang = self.lang;
        let p = crate::design::palette(ctx.global_style().visuals.dark_mode);
        let mut minimize = false;
        let mut close_software = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("wag_close_choice"))
            .backdrop_color(egui::Color32::from_black_alpha(110))
            .frame(
                egui::Frame::new()
                    .fill(p.panel)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .inner_margin(egui::Margin::same(16))
                    .corner_radius(egui::CornerRadius::same(6)),
            )
            .show(ctx, |ui| {
                ui.set_width(440.0);
                ui.label(crate::design::title(
                    lang.pick("关闭 WinAppGuard", "Close WinAppGuard"),
                ));
                ui.add_space(8.0);
                ui.add(
                    egui::Label::new(crate::design::label(lang.pick(
                        "请选择关闭窗口时的操作：",
                        "Choose what to do when closing the window:",
                    )))
                    .wrap(),
                );
                ui.add_space(10.0);
                ui.checkbox(
                    &mut self.close_choice_remember,
                    lang.pick("记住我的选择", "Remember my choice"),
                );
                ui.add_space(12.0);
                let footer_width = ui.available_width();
                ui.allocate_ui_with_layout(
                    egui::vec2(footer_width, 28.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        if crate::design::primary_button(
                            ui,
                            lang.pick("最小化到托盘", "Minimize to tray"),
                        )
                        .clicked()
                        {
                            minimize = true;
                        }
                        if crate::design::button(
                            ui,
                            lang.pick("关闭软件", "Close software"),
                        )
                        .clicked()
                        {
                            close_software = true;
                        }
                        if crate::design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                            cancel = true;
                        }
                    },
                );
            });
        if minimize {
            if self.close_choice_remember {
                self.close_action = Some(CloseAction::MinimizeToTray);
                self.save_settings();
            }
            self.minimize_to_tray(ctx);
        } else if close_software {
            self.close_choice_open = false;
            self.close_confirm_remember = self.close_choice_remember;
            self.close_confirm_direct = false;
            self.close_choice_remember = false;
            self.close_confirm_open = true;
        } else if cancel || modal.should_close() {
            self.close_choice_open = false;
            self.close_choice_remember = false;
        }
    }

    fn close_confirm_modal(&mut self, ctx: &egui::Context) {
        if !self.close_confirm_open {
            return;
        }
        let lang = self.lang;
        let p = crate::design::palette(ctx.global_style().visuals.dark_mode);
        let mut confirm = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("wag_close_confirm"))
            .backdrop_color(egui::Color32::from_black_alpha(110))
            .frame(
                egui::Frame::new()
                    .fill(p.panel)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .inner_margin(egui::Margin::same(16))
                    .corner_radius(egui::CornerRadius::same(6)),
            )
            .show(ctx, |ui| {
                ui.set_width(420.0);
                ui.label(crate::design::title(
                    lang.pick("关闭 WinAppGuard", "Close WinAppGuard"),
                ));
                ui.add_space(8.0);
                ui.add(
                    egui::Label::new(crate::design::label(lang.pick(
                        "关闭软件仍会保留已有防火墙规则；规则仍在服务中持续生效。",
                        "Closing the software still keeps existing firewall rules; they remain enforced by the service.",
                    )))
                    .wrap(),
                );
                ui.add_space(10.0);
                ui.checkbox(
                    &mut self.close_confirm_direct,
                    lang.pick(
                        "以后不再提示，直接退出",
                        "Don't ask again, exit directly",
                    ),
                );
                ui.add_space(12.0);
                let footer_width = ui.available_width();
                ui.allocate_ui_with_layout(
                    egui::vec2(footer_width, 28.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        if crate::design::primary_button(
                            ui,
                            lang.pick("关闭软件", "Close software"),
                        )
                        .clicked()
                        {
                            confirm = true;
                        }
                        if crate::design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                            cancel = true;
                        }
                    },
                );
            });
        if confirm {
            if self.close_confirm_direct {
                self.close_action = Some(CloseAction::ExitDirectly);
                self.save_settings();
            } else if self.close_confirm_remember {
                self.close_action = Some(CloseAction::Close);
                self.save_settings();
            }
            self.close_confirm_open = false;
            self.close_confirm_remember = false;
            self.close_confirm_direct = false;
            self.allow_quit = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if cancel || modal.should_close() {
            self.close_confirm_open = false;
            self.close_confirm_remember = false;
            self.close_confirm_direct = false;
        }
    }

    pub(crate) fn notify_page_error(&mut self, scope: &str, message: Option<String>) {
        let message = message
            .map(|message| message.trim().to_string())
            .filter(|message| !message.is_empty());
        match message {
            Some(message) => {
                if self.page_error_notified.get(scope).map(String::as_str)
                    != Some(message.as_str())
                {
                    self.page_error_notified.insert(scope.to_string(), message.clone());
                    self.push_toast(false, message);
                }
            }
            None => {
                self.page_error_notified.remove(scope);
            }
        }
    }

    pub(crate) fn clear_page_error_notifications(&mut self) {
        self.page_error_notified.clear();
    }

    pub(crate) fn push_toast(&mut self, success: bool, message: String) {
        if message.trim().is_empty() {
            return;
        }
        if self.toasts.len() >= TOAST_MAX_COUNT {
            self.toasts.remove(0);
        }
        let created_ms = self.now_ms();
        self.toasts.push(Toast {
            success,
            message,
            created_ms,
        });
    }

    pub(crate) fn toast_overlay(&mut self, ui: &mut egui::Ui) {
        let now_ms = self.now_ms();
        self.toasts
            .retain(|toast| !toast_expired(toast.created_ms, now_ms));
        if self.toasts.is_empty() {
            self.toast_stack_rect = egui::Rect::NOTHING;
            return;
        }
        let ctx = ui.ctx().clone();
        let p = crate::design::pal(ui);
        let hover_pos = ctx.pointer_hover_pos();
        let expanded = self.toasts.len() > 1
            && hover_pos.is_some_and(|pos| self.toast_stack_rect.expand(4.0).contains(pos));
        let mut toasts = std::mem::take(&mut self.toasts);
        let mut dismiss: Option<usize> = None;
        let response = egui::Area::new(egui::Id::unique("wag_toast_overlay"))
            .order(egui::Order::Foreground)
            .anchor(
                egui::Align2::RIGHT_BOTTOM,
                egui::Vec2::new(-16.0, -TOAST_BOTTOM_OFFSET),
            )
            .interactable(true)
            .show(&ctx, |ui| {
                ui.set_width(TOAST_WIDTH);
                ui.spacing_mut().item_spacing = egui::Vec2::new(0.0, if expanded { 8.0 } else { 0.0 });
                let count = toasts.len();
                for (index, toast) in toasts.iter().enumerate() {
                    let is_newest = index + 1 == count;
                    if !expanded && !is_newest {
                        let depth = count - 1 - index;
                        let inset = (depth as f32 * 6.0).min(30.0);
                        let (rect, _) = ui.allocate_exact_size(
                            egui::Vec2::new(ui.available_width(), 6.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect_filled(
                            rect.shrink2(egui::Vec2::new(inset, 0.0)),
                            egui::CornerRadius::same(6),
                            p.panel,
                        );
                        ui.painter().rect_stroke(
                            rect.shrink2(egui::Vec2::new(inset, 0.0)),
                            egui::CornerRadius::same(6),
                            egui::Stroke::new(1.0, p.border),
                            egui::StrokeKind::Inside,
                        );
                        continue;
                    }
                    if toast_card(ui, toast, &p) {
                        dismiss = Some(index);
                    }
                }
            });
        if let Some(index) = dismiss {
            if index < toasts.len() {
                toasts.remove(index);
            }
        }
        self.toasts = toasts;
        self.toast_stack_rect = response.response.rect;
    }

    pub(crate) fn nav_menu(&mut self, ui: &mut egui::Ui) {
        let items = nav_menu_items(self.lang);
        crate::design::bar_frame(ui, false, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                egui::ScrollArea::horizontal()
                    .id_salt("wag_nav_menu_scroll")
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            for (title, page) in items {
                                if crate::design::nav_tab(ui, title, self.page == page).clicked()
                                {
                                    self.switch_page(page);
                                }
                            }
                        });
                    });
            });
        });
    }

    pub(crate) fn update_tray_tooltip(&self) {
        if let Some(tray) = &self.tray {
            tray.set_tooltip(lang_tray_tooltip(
                self.lang,
                false,
                self.incident_banner.is_some(),
            ));
        }
    }
}
