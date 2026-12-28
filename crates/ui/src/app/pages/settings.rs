use super::super::*;
use crate::design::ResponseTooltipExt as _;

impl WagApp {
    pub(crate) fn settings_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let before_lang = self.lang;
        let before_theme = self.theme_mode;

        fn render_left(app: &mut WagApp, ui: &mut egui::Ui) {
            app.notify_page_error("settings.autostart", app.autostart_error.clone());
            let language_label = app.t(Text::Language);
            let theme_label = app.t(Text::Theme);
            let auto_label = app.t(Text::ThemeAuto);
            let light_label = app.t(Text::ThemeLight);
            let dark_label = app.t(Text::ThemeDark);
            design::panel(ui, |ui| {
                design::panel_head(ui, app.lang.pick("常规", "General"), |_| {});
                design::form_grid_with_label_width(ui, 110.0, |grid| {
                    grid.item(language_label, None, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            for value in Lang::ALL {
                                ui.radio_value(&mut app.lang, value, value.display_name());
                            }
                        });
                    });
                    grid.item(theme_label, None, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.radio_value(&mut app.theme_mode, ThemeMode::Auto, auto_label);
                            ui.radio_value(&mut app.theme_mode, ThemeMode::Light, light_label);
                            ui.radio_value(&mut app.theme_mode, ThemeMode::Dark, dark_label);
                        });
                    });
                    let lang = app.lang;
                    grid.item_tooltip(
                        lang.pick("关闭窗口时", "When closing the window"),
                        lang.pick(
                            "控制点击窗口关闭按钮时的行为，可覆盖关闭弹窗中勾选“记住我的选择/以后不再提示”后保存的设置。",
                            "Controls what happens when the window close button is clicked, overriding a choice saved by \"Remember my choice\" or \"Don't ask again\" in the close dialogs.",
                        ),
                        |ui| {
                            let mut close_action = app.close_action;
                            ui.horizontal_wrapped(|ui| {
                                for choice in CLOSE_ACTION_CHOICES {
                                    ui.radio_value(
                                        &mut close_action,
                                        choice,
                                        close_action_choice_label(choice, lang),
                                    );
                                }
                            });
                            if close_action != app.close_action {
                                app.close_action = close_action;
                                app.save_settings();
                            }
                        },
                    );
                    grid.item(lang.pick("开机自启", "Start with Windows"), None, |ui| {
                            ui.vertical(|ui| {
                                let mut autostart_enabled = app.autostart_enabled;
                                if ui
                                    .checkbox(
                                        &mut autostart_enabled,
                                        if app.autostart_enabled {
                                            lang.pick(
                                                "已开启（当前用户登录后自动启动）",
                                                "Enabled for current user",
                                            )
                                        } else {
                                            lang.pick("已关闭", "Disabled")
                                        },
                                    )
                                    .changed()
                                {
                                    match autostart::set_enabled(autostart_enabled) {
                                        Ok(()) => {
                                            app.autostart_enabled = autostart_enabled;
                                            app.autostart_error = None;
                                        }
                                        Err(err) => {
                                            app.autostart_error = Some(err);
                                        }
                                    }
                                }
                            });
                        },
                    );
                    grid.item_tooltip(
                        lang.pick("启动权限", "Startup privilege"),
                        lang.pick(
                            "开启后，下次启动界面会自动请求管理员权限；受保护模式已启用时不需要管理员权限。",
                            "When enabled, the next launch automatically requests administrator permission; protected mode does not need administrator rights.",
                        ),
                        |ui| {
                            ui.vertical(|ui| {
                                let mut run_as_admin = app.run_as_admin_enabled;
                                if ui
                                    .checkbox(
                                        &mut run_as_admin,
                                        lang.pick(
                                            "以后启动时以管理员身份运行",
                                            "Start as administrator from now on",
                                        ),
                                    )
                                    .changed()
                                {
                                    app.run_as_admin_enabled = run_as_admin;
                                    app.save_settings();
                                }
                                if app.run_as_admin_enabled
                                    && !protected::is_current_process_elevated()
                                {
                                    ui.label(
                                        design::hint(lang.pick(
                                            "下次启动生效；也可在托盘右键选择“以管理员身份运行”立即重启。",
                                            "Takes effect on next launch; or use \"Run as administrator\" in the tray menu to restart now.",
                                        ))
                                        .color(design::pal(ui).text3),
                                    );
                                }
                            });
                        },
                    );
                });
            });
            ui.add_space(12.0);

            let lang = app.lang;
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("网络与隐私", "Network & privacy"), |_| {});
                design::form_grid(ui, |grid| {
                    grid.item_tooltip(
                        lang.pick("IP 地理位置与归属", "IP geolocation & ownership"),
                        lang.pick(
                            "IP 地理位置与归属 · 默认关闭；开启后仅向 ipwho.is:443 与 whois.cymru.com:43 发送公网 IP。",
                            "IP geolocation & ownership · off by default; only public IPs are sent to ipwho.is:443 and whois.cymru.com:43.",
                        ),
                        |ui| {
                            ui.vertical(|ui| {
                                let mut ip_enabled =
                                    app.ip_ownership_enabled || app.ip_ownership_confirm;
                                let response = ui.checkbox(
                                    &mut ip_enabled,
                                    lang.pick(
                                        "启用 IP 地理位置与归属查询",
                                        "Enable IP geolocation & ownership lookup",
                                    ),
                                );
                                if response.changed() {
                                    if ip_enabled && !app.ip_ownership_enabled {
                                        app.ip_ownership_confirm = true;
                                    } else if !ip_enabled && app.ip_ownership_enabled {
                                        app.ip_ownership_enabled = false;
                                        app.ip_ownership_confirm = false;
                                        app.save_settings();
                                    } else if !ip_enabled {
                                        app.ip_ownership_confirm = false;
                                    }
                                }
                                if !app.ip_ownership_enabled && app.ip_ownership_confirm {
                                    let mut open = true;
                                    let confirmed = design::confirm_popup_open(
                                        ui,
                                        &response,
                                        "ip_ownership_privacy",
                                        &mut open,
                                        ip_privacy_notice(lang),
                                        lang.pick("确认开启", "Confirm enable"),
                                        lang.pick("取消", "Cancel"),
                                    );
                                    if confirmed {
                                        app.ip_ownership_enabled = true;
                                        app.ip_ownership_notice_shown = true;
                                        app.save_settings();
                                    }
                                    app.ip_ownership_confirm = open && !confirmed;
                                }
                            });
                        },
                    );
                });
            });
            ui.add_space(12.0);

            let service_protected = match &app.service {
                ServiceState::Online(payload) => Some(payload.protected_mode),
                _ => None,
            };
            app.notify_page_error(
                "settings.protected",
                app.protected_info.error.clone(),
            );
            design::panel(ui, |ui| {
                design::panel_head_tabs(
                    ui,
                    |ui| {
                        let response = ui.label(design::title(
                            lang.pick("受保护模式", "Protected Mode"),
                        ));
                        response.hover_tip(lang.pick(
                            "受保护模式使用所有者账户的加密密钥为控制面请求签名，只有所有者账户能修改防火墙规则与设置。可直接点击下方按钮开启或关闭；开启会为当前账户生成新密钥并收紧服务权限（需要一次管理员授权），关闭会删除密钥并恢复服务默认权限。",
                            "Protected Mode uses the owner account's cryptographic key to sign control-plane requests, so only the owner can change firewall rules and settings. Use the buttons below to enable or disable it; enabling generates a new key for the current account and tightens service permissions (one administrator authorization), disabling removes the key and restores default service permissions.",
                        ));
                    },
                    |_| {},
                );
                design::kv_row_tooltip(
                    ui,
                    lang.pick("本地受保护模式", "Local protected mode"),
                    lang.pick(
                        "本机界面是否检测到受保护模式配置与所有者密钥。已配置后界面请求会自动签名；通过管理员执行 svc.exe --install-service --protected-mode 开启，执行 svc.exe --uninstall-service 关闭并删除配置。",
                        "Whether this UI detects protected-mode configuration and owner keys. When configured, UI requests are signed automatically. Enable with svc.exe --install-service --protected-mode as administrator; disable with svc.exe --uninstall-service, which removes the configuration.",
                    ),
                    |ui| {
                        if app.protected_info.configured {
                            design::chip(ui, lang.pick("已配置", "Configured"), design::Tone::Ok);
                        } else {
                            design::chip(
                                ui,
                                lang.pick("未配置", "Not configured"),
                                design::Tone::Mute,
                            );
                        }
                    },
                );
                design::kv_row_tooltip(
                    ui,
                    lang.pick("本地请求签名器", "Local request signer"),
                    lang.pick(
                        "界面使用本地所有者私钥为控制面请求签名。可用表示密钥已加载且能通过本地验签；不可用时请确认当前登录账户是否为所有者，或使用 svc.exe --repair 修复。",
                        "The UI signs control-plane requests with the local owner private key. Ready means the key loaded and passed local verification; if unavailable, confirm the signed-in account is the owner or run svc.exe --repair.",
                    ),
                    |ui| {
                        if app.protected_info.signer_ready {
                            design::chip(
                                ui,
                                lang.pick("可用（所有请求将自动签名）", "Ready (requests are signed)"),
                                design::Tone::Ok,
                            );
                        } else {
                            design::chip(ui, lang.pick("不可用", "Unavailable"), design::Tone::Mute);
                        }
                    },
                );
                design::kv_row_tooltip(
                    ui,
                    lang.pick("服务端受保护模式", "Service protected mode"),
                    lang.pick(
                        "服务端是否强制校验所有者签名。启用后非所有者或未签名请求会被拒绝；配置损坏时服务会失败关闭控制面。该状态由服务端受保护模式配置决定，重新安装或卸载受保护模式可改变。",
                        "Whether the service enforces owner signatures. When enabled, non-owner or unsigned requests are rejected; corrupted configuration fails closed on the control plane. Reinstalling or uninstalling protected mode changes this state.",
                    ),
                    |ui| match service_protected {
                        Some(true) => {
                            design::chip(ui, lang.pick("已启用", "Enabled"), design::Tone::Ok);
                        }
                        Some(false) => {
                            design::chip(ui, lang.pick("未启用", "Disabled"), design::Tone::Warn);
                        }
                        None => {
                            design::chip(
                                ui,
                                lang.pick("服务离线", "Service offline"),
                                design::Tone::Mute,
                            );
                        }
                    },
                );
                design::panel_body(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if app.protected_info.configured {
                            let button_response = ui
                                .add_enabled_ui(!app.op_in_flight, |ui| {
                                    design::danger_button(
                                        ui,
                                        lang.pick("关闭受保护模式", "Disable protected mode"),
                                    )
                                })
                                .inner;
                            if button_response.clicked() {
                                app.protected_confirm_open = true;
                            }
                            let confirmed = design::confirm_popup_open(
                                ui,
                                &button_response,
                                "protected_disable",
                                &mut app.protected_confirm_open,
                                lang.pick(
                                    "关闭受保护模式会停止服务、删除所有者密钥与配置，并恢复服务默认权限，然后重新启动服务。是否继续？",
                                    "Disabling protected mode stops the service, deletes owner keys and configuration, restores default service permissions, then restarts the service. Continue?",
                                ),
                                lang.pick("确认关闭", "Confirm disable"),
                                lang.pick("取消", "Cancel"),
                            );
                            if confirmed {
                                app.spawn_disable_protected_mode();
                            }
                        } else {
                            let button_response = ui
                                .add_enabled_ui(!app.op_in_flight, |ui| {
                                    design::primary_button(
                                        ui,
                                        lang.pick("开启受保护模式", "Enable protected mode"),
                                    )
                                })
                                .inner;
                            if button_response.clicked() {
                                app.protected_confirm_open = true;
                            }
                            let confirmed = design::confirm_popup_open(
                                ui,
                                &button_response,
                                "protected_enable",
                                &mut app.protected_confirm_open,
                                lang.pick(
                                    "开启受保护模式会以当前登录账户作为所有者生成新的加密密钥、收紧服务权限并重启服务（需要管理员授权）。之后只有该账户能修改防火墙规则与设置。是否继续？",
                                    "Enabling protected mode generates a new encryption key for the current account as owner, tightens service permissions and restarts the service (administrator authorization required). Only that account can change firewall rules and settings afterwards. Continue?",
                                ),
                                lang.pick("确认开启", "Confirm enable"),
                                lang.pick("取消", "Cancel"),
                            );
                            if confirmed {
                                app.spawn_enable_protected_mode();
                            }
                        }
                        ui.label(
                            design::hint(lang.pick(
                                "点击按钮即可完成操作，无需手动执行命令。",
                                "Use the button above; no manual commands required.",
                            ))
                            .color(design::pal(ui).text3),
                        );
                    });
                });
            });
        }

        fn render_right(app: &mut WagApp, ui: &mut egui::Ui) {
            let lang = app.lang;
            let current_version = env!("CARGO_PKG_VERSION");
            let checking = app.update_checking;
            let downloading = app.update_download_progress.is_some();
            let installing = app.update_installing;
            let update_busy = checking || downloading || installing;
            let progress_snapshot = app
                .update_download_progress
                .as_ref()
                .map(|progress| progress.snapshot());
            let release = app.update_release.clone();
            let check_error = app.update_check_error.clone();
            let up_to_date = app.update_up_to_date.clone();
            let downloaded = app.update_downloaded.clone();
            app.notify_page_error("settings.update_check", check_error.clone());
            app.notify_page_error(
                "settings.update_download",
                app.update_download_error.clone(),
            );
            let mut start_check = false;
            let mut start_download = false;
            let mut start_install: Option<(String, PathBuf)> = None;
            let mut start_export: Option<PathBuf> = None;
            let mut start_import: Option<ImportedConfig> = None;
            ui.add_space(12.0);

            design::panel(ui, |ui| {
                design::panel_head(ui, app.t(Text::DataPaths), |_| {});
                design::kv_row(ui, app.t(Text::ServiceDataDir), |ui| {
                    let path = app.paths.service_data_dir().display().to_string();
                    design::truncated_label(ui, design::mono(path));
                });
                design::kv_row_tooltip(
                    ui,
                    app.t(Text::ServiceLogsDir),
                    lang.pick(
                        "服务按天写入 service-YYYYMMDD.log（保留 14 天），软件出现问题时可将此目录下的日志打包用于排查。",
                        "The service writes daily logs to service-YYYYMMDD.log (kept for 14 days); include this folder when reporting issues.",
                    ),
                    |ui| {
                        let path = app.paths.service_logs_dir().display().to_string();
                        design::truncated_label(ui, design::mono(path));
                    },
                );
                design::kv_row(ui, app.t(Text::LocalDataDir), |ui| {
                    let path = app.paths.local_data_dir().display().to_string();
                    design::truncated_label(ui, design::mono(path));
                });
                design::kv_row(ui, app.t(Text::SettingsFile), |ui| {
                    let path = app.settings_store.path().display().to_string();
                    design::truncated_label(ui, design::mono(path));
                });
            });
            ui.add_space(12.0);

            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("导出/清理", "Export / Cleanup"), |_| {});
                design::panel_body(ui, |ui| {
                    ui.label(design::muted(lang.pick(
                        "导出当前规则与配置（语言、主题、IP 地理位置查询、开机自启、防火墙开关与局域网放行等）到自选位置，或从导出文件导入规则与配置。清理会删除测试期间产生的规则、日志、事件、统计、告警、程序画像、导出和诊断数据，保留界面设置与受保护模式密钥。",
                        "Export current rules and configuration (language, theme, IP geolocation lookup, autostart, firewall switch and LAN allowance) to a location you choose, or import rules and configuration from an exported file. Cleanup deletes rules, logs, events, statistics, alerts, program profiles, exports and diagnostics created during testing, while keeping UI settings and protected-mode keys.",
                    )));
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled_ui(
                                !app.op_in_flight,
                                |ui| {
                                    design::primary_button(
                                        ui,
                                        lang.pick("导出规则与配置", "Export rules & config"),
                                    )
                                },
                            )
                            .inner
                            .clicked()
                        {
                            let timestamp = chrono::Local::now()
                                .format("%Y%m%d-%H%M%S")
                                .to_string();
                            let default_name = config_export_file_name(&timestamp);
                            if let Some(path) = crate::file_dialog::pick_save_file(
                                lang.pick("导出规则与配置", "Export rules & config"),
                                "JSON",
                                "*.json",
                                &default_name,
                                "json",
                            ) {
                                start_export = Some(ensure_json_extension(
                                    std::path::Path::new(&path),
                                ));
                            }
                        }
                        if ui
                            .add_enabled_ui(!app.op_in_flight, |ui| {
                                design::button(
                                    ui,
                                    lang.pick("导入规则与配置", "Import rules & config"),
                                )
                            })
                            .inner
                            .clicked()
                        {
                            if let Some(path) = crate::file_dialog::pick_file(
                                lang.pick(
                                    "选择导出的规则与配置文件",
                                    "Choose exported rules & config file",
                                ),
                                "JSON",
                                "*.json",
                            ) {
                                let parsed = std::fs::read_to_string(&path)
                                    .map_err(|err| format!("读取文件失败: {err}"))
                                    .and_then(|content| parse_config_export(&content));
                                match parsed {
                                    Ok(imported) => {
                                        app.apply_imported_ui_config(&imported);
                                        start_import = Some(imported);
                                    }
                                    Err(err) => {
                                        let message = format!(
                                            "{}: {err}",
                                            lang.pick("导入失败", "Import failed")
                                        );
                                        app.push_toast(false, message);
                                    }
                                }
                            }
                        }
                        let delete_response = ui
                            .add_enabled_ui(!app.op_in_flight, |ui| {
                                design::danger_button(
                                    ui,
                                    lang.pick("删除软件产生的数据", "Delete generated data"),
                                )
                            })
                            .inner;
                        if !app.op_in_flight
                            && design::confirm_popup(
                                ui,
                                &delete_response,
                                "cleanup_test_data",
                                lang.pick(
                                    "确认删除软件产生的数据？此操作不可恢复。",
                                    "Delete all generated data? This cannot be undone.",
                                ),
                                lang.pick("确认删除", "Confirm delete"),
                                lang.pick("取消", "Cancel"),
                            )
                        {
                            app.spawn_cleanup_test_data();
                        }
                    });
                });
            });
            ui.add_space(12.0);

            design::panel(ui, |ui| {
                design::panel_head(ui, app.t(Text::About), |ui| {
                    let version_label = format!("v{current_version}");
                    design::chip(ui, &version_label, design::Tone::Mute);
                });
                design::panel_body(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let check_label = if checking {
                            lang.pick("正在检查更新…", "Checking for updates…")
                        } else {
                            lang.pick("检查更新", "Check for updates")
                        };
                        if ui
                            .add_enabled_ui(
                                !update_busy,
                                |ui| design::button(ui, check_label),
                            )
                            .inner
                            .clicked()
                        {
                            start_check = true;
                        }
                        if let Some(release) = &release {
                            if progress_snapshot.is_none() {
                                let downloaded_current = downloaded
                                    .as_ref()
                                    .is_some_and(|(version, _)| version == &release.version);
                                if downloaded_current && !installing {
                                    if ui
                                        .add_enabled_ui(
                                            !update_busy,
                                            |ui| {
                                                design::primary_button(
                                                    ui,
                                                    lang.pick("立即安装", "Install now"),
                                                )
                                            },
                                        )
                                        .inner
                                        .clicked()
                                    {
                                        if let Some((version, path)) = &downloaded {
                                            start_install =
                                                Some((version.clone(), path.clone()));
                                        }
                                    }
                                }
                                let button_label = if downloaded_current {
                                    lang.pick("重新下载更新", "Download again").to_string()
                                } else {
                                    crate::update::download_version_button_label(
                                        lang,
                                        &release.version,
                                    )
                                };
                                if ui
                                    .add_enabled_ui(
                                        !update_busy,
                                        |ui| design::button(ui, button_label),
                                    )
                                    .inner
                                    .clicked()
                                {
                                    start_download = true;
                                }
                            }
                        }
                    });
                    if let Some(latest) = &up_to_date {
                        ui.add_space(6.0);
                        let text = match lang {
                            Lang::Zh => format!("当前已是最新版本（最新 v{latest}）"),
                            Lang::En => format!("Up to date (latest v{latest})"),
                        };
                        design::chip(ui, &text, design::Tone::Ok);
                    }
                    if let Some(release) = &release {
                        ui.add_space(6.0);
                        if !release.notes.trim().is_empty() {
                            let blocks = crate::update::parse_markdown(&release.notes);
                            let max_height = if blocks.len() > 8 { 220.0 } else { f32::INFINITY };
                            egui::ScrollArea::vertical()
                                .id_salt("wag_update_notes_scroll")
                                .max_height(max_height)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    render_markdown_notes(ui, &blocks);
                                });
                        }
                        if let Some(snapshot) = progress_snapshot {
                            ui.add_space(6.0);
                            let fraction = crate::update::update_progress_percent(
                                snapshot.received,
                                snapshot.total,
                            )
                            .map(|percent| percent as f32 / 100.0)
                            .unwrap_or(0.0);
                            ui.add(egui::ProgressBar::new(fraction).show_percentage());
                            ui.label(design::muted(crate::update::update_progress_label(
                                lang, snapshot,
                            )));
                        } else if installing {
                            ui.add_space(6.0);
                            ui.label(design::muted(
                                crate::update::installer_starting_message(lang, &release.version),
                            ));
                        } else if let Some((version, path)) = &downloaded {
                            if version == &release.version {
                                design::chip(
                                    ui,
                                    lang.pick("更新包已下载", "Update package downloaded"),
                                    design::Tone::Ok,
                                );
                                design::truncated_label(
                                    ui,
                                    design::mono(path.display().to_string()),
                                );
                            }
                        }
                    } else if !checking && check_error.is_none() {
                        ui.label(design::muted(lang.pick(
                            "检查新版本并在下载后自动启动安装程序升级。",
                            "Check for a new version; the installer launches automatically after download.",
                        )));
                    }
                });
            });
            if start_check {
                app.spawn_update_check();
            }
            if start_download {
                app.spawn_update_download();
            }
            if let Some((version, path)) = start_install {
                app.spawn_update_install(version, path);
            }
            if let Some(dest) = start_export {
                app.spawn_export_configuration(dest);
            }
            if let Some(imported) = start_import {
                app.spawn_import_configuration(imported);
            }
        }

        if ui.available_width() >= 960.0 {
            design::split_columns(ui, 2, 12.0, |columns| {
                render_left(self, &mut columns[0]);
                render_right(self, &mut columns[1]);
            });
        } else {
            render_left(self, ui);
            ui.add_space(12.0);
            render_right(self, ui);
        }

        if self.theme_mode != before_theme {
            self.last_system_dark = theme::system_prefers_dark();
            theme::apply(ui.ctx(), self.theme_mode);
            self.last_theme_check_ms = self.now_ms();
        }
        if self.lang != before_lang || self.theme_mode != before_theme {
            self.save_settings();
        }
    }
}

fn append_markdown_inlines(
    job: &mut egui::text::LayoutJob,
    inlines: &[crate::update::MarkdownInline],
    palette: &crate::design::Palette,
    size: f32,
    heading: bool,
) {
    use crate::update::MarkdownInline;
    let regular = if heading {
        egui::FontId::new(size, crate::theme::bold_family())
    } else {
        egui::FontId::proportional(size)
    };
    let bold = egui::FontId::new(size, crate::theme::bold_family());
    let push = |job: &mut egui::text::LayoutJob, text: &str, format: egui::text::TextFormat| {
        if !text.is_empty() {
            job.append(text, 0.0, format);
        }
    };
    for inline in inlines {
        match inline {
            MarkdownInline::Text(text) => push(
                job,
                text,
                egui::text::TextFormat {
                    font_id: regular.clone(),
                    color: palette.text,
                    ..Default::default()
                },
            ),
            MarkdownInline::Strong(text) => push(
                job,
                text,
                egui::text::TextFormat {
                    font_id: bold.clone(),
                    color: palette.text,
                    ..Default::default()
                },
            ),
            MarkdownInline::Emphasis(text) => push(
                job,
                text,
                egui::text::TextFormat {
                    font_id: regular.clone(),
                    color: palette.text,
                    italics: true,
                    ..Default::default()
                },
            ),
            MarkdownInline::Strike(text) => push(
                job,
                text,
                egui::text::TextFormat {
                    font_id: regular.clone(),
                    color: palette.text2,
                    strikethrough: egui::Stroke::new(1.0, palette.text2),
                    ..Default::default()
                },
            ),
            MarkdownInline::Code(text) => push(
                job,
                text,
                egui::text::TextFormat {
                    font_id: egui::FontId::monospace((size - 0.5).max(10.0)),
                    color: palette.accent,
                    background: palette.thead,
                    background_margin: egui::Margin::symmetric(2, 0),
                    background_corner_radius: egui::CornerRadius::same(3),
                    ..Default::default()
                },
            ),
            MarkdownInline::Link { text, .. } => push(
                job,
                text,
                egui::text::TextFormat {
                    font_id: regular.clone(),
                    color: palette.accent,
                    underline: egui::Stroke::new(1.0, palette.accent),
                    ..Default::default()
                },
            ),
        }
    }
}

fn push_markdown_label(ui: &mut egui::Ui, mut job: egui::text::LayoutJob) {
    job.wrap.max_width = ui.available_width();
    ui.add(egui::Label::new(job).wrap());
}

fn render_markdown_notes(ui: &mut egui::Ui, blocks: &[crate::update::MarkdownBlock]) {
    use crate::update::MarkdownBlock;
    let palette = crate::design::pal(ui);
    for block in blocks {
        match block {
            MarkdownBlock::Heading { level, inlines } => {
                let size = match level {
                    1 => 14.5,
                    2 => 13.5,
                    3 => 13.0,
                    _ => 12.5,
                };
                let mut job = egui::text::LayoutJob::default();
                append_markdown_inlines(&mut job, inlines, &palette, size, true);
                push_markdown_label(ui, job);
                ui.add_space(2.0);
            }
            MarkdownBlock::Paragraph(inlines) => {
                let mut job = egui::text::LayoutJob::default();
                append_markdown_inlines(&mut job, inlines, &palette, 12.5, false);
                push_markdown_label(ui, job);
                ui.add_space(4.0);
            }
            MarkdownBlock::Bullet(inlines) => {
                let mut job = egui::text::LayoutJob::default();
                job.append(
                    "• ",
                    0.0,
                    egui::text::TextFormat {
                        font_id: egui::FontId::proportional(12.5),
                        color: palette.text2,
                        ..Default::default()
                    },
                );
                append_markdown_inlines(&mut job, inlines, &palette, 12.5, false);
                push_markdown_label(ui, job);
                ui.add_space(2.0);
            }
            MarkdownBlock::Numbered { number, inlines } => {
                let mut job = egui::text::LayoutJob::default();
                job.append(
                    &format!("{number}. "),
                    0.0,
                    egui::text::TextFormat {
                        font_id: egui::FontId::proportional(12.5),
                        color: palette.text2,
                        ..Default::default()
                    },
                );
                append_markdown_inlines(&mut job, inlines, &palette, 12.5, false);
                push_markdown_label(ui, job);
                ui.add_space(2.0);
            }
            MarkdownBlock::CodeBlock(code) => {
                egui::Frame::new()
                    .fill(palette.thead)
                    .stroke(egui::Stroke::new(1.0, palette.border))
                    .corner_radius(egui::CornerRadius::same(4))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(code)
                                    .monospace()
                                    .size(11.5)
                                    .color(palette.text),
                            )
                            .wrap(),
                        );
                    });
                ui.add_space(4.0);
            }
            MarkdownBlock::Rule => {
                ui.separator();
            }
        }
    }
}
