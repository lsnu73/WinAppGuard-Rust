use super::super::*;

impl WagApp {
    pub(crate) fn settings_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let before_lang = self.lang;
        let before_theme = self.theme_mode;

        // 把 i18n 长句按 P1–P9 标记拆成九段；找不到标记时整句落在 P1。
        fn about_sections(body: &str) -> [String; 9] {
            let mut sections: [String; 9] = std::array::from_fn(|_| String::new());
            let marks: Vec<Option<usize>> = (1..=9)
                .map(|n| body.find(&format!("P{n} ")))
                .collect();
            if marks.iter().all(Option::is_some) {
                let positions: Vec<usize> = marks.iter().map(|mark| mark.unwrap()).collect();
                if positions.windows(2).all(|pair| pair[0] < pair[1]) {
                    for index in 0..9 {
                        let start = positions[index] + 3;
                        let end = positions.get(index + 1).copied().unwrap_or(body.len());
                        sections[index] = body[start..end]
                            .trim()
                            .trim_end_matches(|c| c == '；' || c == ';')
                            .trim()
                            .to_string();
                    }
                    return sections;
                }
            }
            sections[0] = body.to_string();
            sections
        }

        fn render_left(app: &mut WagApp, ui: &mut egui::Ui) {
            let language_label = app.t(Text::Language);
            let theme_label = app.t(Text::Theme);
            let auto_label = app.t(Text::ThemeAuto);
            let light_label = app.t(Text::ThemeLight);
            let dark_label = app.t(Text::ThemeDark);
            design::panel(ui, |ui| {
                design::panel_head(ui, app.lang.pick("常规", "General"), |_| {});
                design::form_grid(ui, |grid| {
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
                    grid.item(
                        lang.pick("开机自启", "Start with Windows"),
                        Some(lang.pick(
                            "退出界面不会删除已有防火墙规则；规则仍在服务中持续生效。",
                            "Closing the UI does not remove firewall rules; they remain enforced by the service.",
                        )),
                        |ui| {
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
                                        Err(err) => app.autostart_error = Some(err),
                                    }
                                }
                                if let Some(err) = &app.autostart_error {
                                    ui.colored_label(design::pal(ui).bad, err);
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
                    grid.item(
                        lang.pick("IP 地理位置与归属", "IP geolocation & ownership"),
                        Some(lang.pick(
                            "IP 地理位置与归属 · 默认关闭；开启后仅向 ipwho.is:443 与 whois.cymru.com:43 发送公网 IP。",
                            "IP geolocation & ownership · off by default; only public IPs are sent to ipwho.is:443 and whois.cymru.com:43.",
                        )),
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
                                if app.ip_ownership_enabled {
                                    design::chip(
                                        ui,
                                        lang.pick(
                                            "已开启（仅公网 IP 会离开本机）",
                                            "Enabled (only public IPs leave this machine)",
                                        ),
                                        design::Tone::Ok,
                                    );
                                } else {
                                    design::chip(
                                        ui,
                                        lang.pick(
                                            "已关闭（零网络流量）",
                                            "Disabled (zero network traffic)",
                                        ),
                                        design::Tone::Mute,
                                    );
                                }
                            });
                        },
                    );
                });
            });
            ui.add_space(12.0);

            let (service_protected, service_owner, service_fingerprint, service_rejections) =
                match &app.service {
                    ServiceState::Online(payload) => (
                        Some(payload.protected_mode),
                        payload.owner_sid.clone(),
                        payload.key_fingerprint.clone(),
                        Some(payload.auth_rejections),
                    ),
                    _ => (None, None, None, None),
                };
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("受保护模式", "Protected Mode"), |_| {});
                design::kv_row(ui, lang.pick("本地受保护模式", "Local protected mode"), |ui| {
                    if app.protected_info.configured {
                        design::chip(ui, lang.pick("已配置", "Configured"), design::Tone::Ok);
                    } else {
                        design::chip(ui, lang.pick("未配置", "Not configured"), design::Tone::Mute);
                    }
                });
                design::kv_row(ui, lang.pick("本地请求签名器", "Local request signer"), |ui| {
                    if app.protected_info.signer_ready {
                        design::chip(
                            ui,
                            lang.pick("可用（所有请求将自动签名）", "Ready (requests are signed)"),
                            design::Tone::Ok,
                        );
                    } else {
                        design::chip(ui, lang.pick("不可用", "Unavailable"), design::Tone::Mute);
                    }
                });
                design::kv_row(
                    ui,
                    lang.pick("服务端受保护模式", "Service protected mode"),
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
                if app.protected_info.configured
                    || app.protected_info.error.is_some()
                    || service_protected != Some(false)
                {
                    egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(14, 8))
                        .show(ui, |ui| {
                            let p = design::pal(ui);
                            if app.protected_info.configured {
                                if let Some(owner) = &app.protected_info.owner_sid {
                                    ui.label(design::mono(format!("Owner SID: {owner}")));
                                }
                                if let Some(fingerprint) = &app.protected_info.key_fingerprint {
                                    ui.label(design::mono(format!(
                                        "Key fingerprint: {fingerprint}"
                                    )));
                                }
                            }
                            if let Some(err) = &app.protected_info.error {
                                ui.colored_label(p.bad, err);
                            }
                            if service_protected == Some(true) {
                                ui.label(design::mono(format!(
                                    "Owner SID: {}  Key fingerprint: {}  Auth rejections: {}",
                                    service_owner.as_deref().unwrap_or("-"),
                                    service_fingerprint.as_deref().unwrap_or("-"),
                                    service_rejections.unwrap_or(0)
                                )));
                            }
                            if service_protected.is_none() {
                                ui.label(
                                    design::muted(lang.pick(
                                        "服务离线，无法查询服务端受保护模式状态。",
                                        "Service offline; service protected mode status unavailable.",
                                    ))
                                    .color(p.text3),
                                );
                            }
                        });
                }
            });
        }

        fn render_right(app: &mut WagApp, ui: &mut egui::Ui) {
            let lang = app.lang;
            let current_version = env!("CARGO_PKG_VERSION");
            let checking = app.update_checking;
            let downloading = app.update_download_progress.is_some();
            let progress_snapshot = app
                .update_download_progress
                .as_ref()
                .map(|progress| progress.snapshot());
            let release = app.update_release.clone();
            let check_error = app.update_check_error.clone();
            let up_to_date = app.update_up_to_date.clone();
            let download_error = app.update_download_error.clone();
            let downloaded = app.update_downloaded.clone();
            let mut start_check = false;
            let mut start_download = false;
            design::panel(ui, |ui| {
                design::panel_head(ui, lang.pick("软件更新", "Software update"), |ui| {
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
                                !checking && !downloading,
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
                                let button_label = if downloaded_current {
                                    lang.pick("重新下载更新", "Download again")
                                } else {
                                    lang.pick("下载更新", "Download update")
                                };
                                if ui
                                    .add_enabled_ui(
                                        !checking && !downloading,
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
                    if let Some(err) = &check_error {
                        ui.add_space(4.0);
                        ui.colored_label(design::pal(ui).bad, err);
                    }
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
                        } else {
                            if let Some(err) = &download_error {
                                ui.colored_label(design::pal(ui).bad, err);
                            }
                            if let Some((version, path)) = &downloaded {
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
                        }
                    } else if !checking && check_error.is_none() {
                        ui.label(design::muted(lang.pick(
                            "检查新版本并在下载后运行安装包升级。",
                            "Check for a new version and run the installer after downloading.",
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
            ui.add_space(12.0);

            design::panel(ui, |ui| {
                design::panel_head(ui, app.t(Text::DataPaths), |_| {});
                design::kv_row(ui, app.t(Text::ServiceDataDir), |ui| {
                    let path = app.paths.service_data_dir().display().to_string();
                    design::truncated_label(ui, design::mono(path));
                });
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
                    ui.label(design::mono(format!(
                        "ui {} · {} {PROTOCOL_VERSION} · rules rev {}",
                        env!("CARGO_PKG_VERSION"),
                        app.t(Text::Protocol),
                        app.rules_revision
                    )));
                });
                let sections = about_sections(app.t(Text::AboutBody));
                for (index, text) in sections.iter().enumerate() {
                    let show_separator = index + 1 < sections.len();
                    design::form_row_width_with_separator(
                        ui,
                        56.0,
                        &format!("P{}", index + 1),
                        None,
                        show_separator,
                        |ui| {
                            ui.label(design::label(text.clone()));
                        },
                    );
                }
            });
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
