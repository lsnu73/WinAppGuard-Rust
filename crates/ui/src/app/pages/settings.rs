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
                                let mut ip_enabled = app.ip_ownership_enabled;
                                if ui
                                    .checkbox(
                                        &mut ip_enabled,
                                        lang.pick(
                                            "启用 IP 地理位置与归属查询",
                                            "Enable IP geolocation & ownership lookup",
                                        ),
                                    )
                                    .changed()
                                {
                                    if ip_enabled && !app.ip_ownership_enabled {
                                        app.ip_ownership_confirm = true;
                                    } else if !ip_enabled && app.ip_ownership_enabled {
                                        app.ip_ownership_enabled = false;
                                        app.ip_ownership_confirm = false;
                                        app.save_settings();
                                    }
                                }
                                if app.ip_ownership_confirm {
                                    ui.colored_label(
                                        design::pal(ui).warn,
                                        lang.pick(
                                            "隐私提示：开启后，程序只会把公网 IP 发送到 ipwho.is:443（HTTPS，查询地理位置/运营商/经纬度）与 whois.cymru.com:43（TCP，查询 ASN/网段）；私有、回环、链路本地、组播等地址绝不会发送。地图在本地离线绘制，不产生额外请求。默认关闭，关闭时不会产生任何网络流量。",
                                            "Privacy: when enabled, only public IPs are sent to ipwho.is:443 (HTTPS, for geolocation/ISP/coordinates) and whois.cymru.com:43 (TCP, for ASN/prefix); private, loopback, link-local and multicast addresses are never sent. The map is drawn locally offline with no extra requests. Off by default with zero network traffic.",
                                        ),
                                    );
                                    ui.horizontal(|ui| {
                                        if design::button(ui, lang.pick("确认开启", "Confirm enable"))
                                            .clicked()
                                        {
                                            app.ip_ownership_enabled = true;
                                            app.ip_ownership_notice_shown = true;
                                            app.ip_ownership_confirm = false;
                                            app.save_settings();
                                        }
                                        if design::button(ui, lang.pick("取消", "Cancel")).clicked() {
                                            app.ip_ownership_confirm = false;
                                        }
                                    });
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
                            "受保护模式使用所有者账户的加密密钥为控制面请求签名，只有所有者账户能修改防火墙规则与设置。开启：管理员执行 svc.exe --install-service --protected-mode；关闭：执行 svc.exe --uninstall-service（会删除密钥与配置）；修复或轮换密钥使用 --repair / --rotate-key。",
                            "Protected Mode uses the owner account's cryptographic key to sign control-plane requests, so only the owner can change firewall rules and settings. Enable with svc.exe --install-service --protected-mode; disable with svc.exe --uninstall-service (deletes keys and config); repair or rotate keys with --repair / --rotate-key.",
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
                design::panel_head(ui, lang.pick("测试数据清理", "Test data cleanup"), |_| {});
                design::panel_body(ui, |ui| {
                    ui.label(design::muted(lang.pick(
                        "删除测试期间产生的规则、日志、事件、统计、告警、程序画像、导出和诊断数据。保留界面设置与受保护模式密钥。",
                        "Delete rules, logs, events, statistics, alerts, program profiles, exports and diagnostics created during testing. UI settings and protected-mode keys are kept.",
                    )));
                    ui.add_space(8.0);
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
            ui.add_space(12.0);

            design::panel(ui, |ui| {
                design::panel_head(ui, app.t(Text::About), |ui| {
                    let version_label = format!("v{current_version}");
                    design::chip(ui, &version_label, design::Tone::Mute);
                });
                design::panel_body(ui, |ui| {
                    ui.label(design::mono(format!(
                        "ui {} · {} {PROTOCOL_VERSION} · rules rev {}",
                        current_version,
                        app.t(Text::Protocol),
                        app.rules_revision
                    )));
                    ui.add_space(8.0);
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
                                    lang.pick("重新下载更新", "Download again")
                                } else {
                                    lang.pick("下载更新", "Download update")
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
                        let title = match lang {
                            Lang::Zh => format!("发现新版本 v{}", release.version),
                            Lang::En => format!("New version v{}", release.version),
                        };
                        design::chip(ui, &title, design::Tone::Warn);
                        if !release.notes.trim().is_empty() {
                            let preview = release
                                .notes
                                .lines()
                                .take(6)
                                .collect::<Vec<_>>()
                                .join("\n");
                            ui.add(egui::Label::new(design::label(preview)).wrap());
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
