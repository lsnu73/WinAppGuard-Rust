use super::super::*;
use crate::design::ResponseTooltipExt as _;

impl WagApp {
    pub(crate) fn connections_page(&mut self, ui: &mut egui::Ui) {
        use crate::design;
        let lang = self.lang;
        let mut pending: Vec<PendingAction> = Vec::new();
        let mut open_editor: Option<RuleEditorState> = None;
        self.notify_page_error(
            "connections.scan",
            self.connections_error.clone().map(|err| {
                format!(
                    "{}: {err}",
                    lang.pick("TCP 连接扫描失败", "TCP connection scan failed")
                )
            }),
        );
        self.notify_page_error(
            "connections.rules",
            self.rules_error.clone().map(|err| {
                format!("{}: {err}", lang.pick("规则状态离线", "Rules offline"))
            }),
        );
        let signatures = self.signature_cache.clone();
        let companies = self.company_cache.clone();
        let ip_ownership_enabled = self.ip_ownership_enabled;
        let ip_ownership = &self.ip_ownership;
        let ip_geo = &self.ip_geo;
        let mut open_ip_detail: Option<String> = None;
        let view_width = ui.available_width();
        let cell_margin_x = ui.visuals().table.cell_margin.sum().x;

        let scan_text = self
            .last_scan_duration_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "-".to_string());
        design::stats_strip(
            ui,
            &[
                design::stat(
                    lang.pick("连接数", "Connections"),
                    self.connections.len().to_string(),
                ),
                design::stat(lang.text(Text::LastScan), scan_text),
            ],
        );

        fn sign_tone(text: &str, lang: Lang) -> design::Tone {
            if text == lang.pick("已签名", "Signed") {
                design::Tone::Ok
            } else if text == lang.pick("未签名", "Unsigned") {
                design::Tone::Warn
            } else if text == lang.pick("签名无效", "Invalid") {
                design::Tone::Bad
            } else {
                design::Tone::Mute
            }
        }
        fn state_tone(state: TcpState) -> design::Tone {
            match state {
                TcpState::Established => design::Tone::Ok,
                TcpState::CloseWait | TcpState::Closing => design::Tone::Warn,
                _ => design::Tone::Mute,
            }
        }

        let mut pending_raw_sort: Option<(SortColumn, bool)> = None;
        let mut pending_summary_sort: Option<(SummarySortColumn, bool)> = None;

        design::panel(ui, |ui| {
        let mut columns = self.connection_columns;
        design::panel_head(ui, lang.pick("网络连接", "Connections"), |ui| {
            connection_columns_menu(ui, lang, self.summary_by_program, &mut columns);
        });
        self.connection_columns = columns;
        design::panel_toolbar(ui, |ui| {
            design::singleline_input(
                ui,
                &mut self.connection_search,
                lang.text(Text::SearchHint),
                280.0,
            );
            ui.checkbox(
                &mut self.hide_loopback,
                lang.pick("隐藏回环", "Hide loopback"),
            );
            ui.checkbox(
                &mut self.hide_listening,
                lang.pick("隐藏监听", "Hide listening"),
            );
            ui.checkbox(
                &mut self.hide_closed,
                lang.pick("隐藏已结束", "Hide closed"),
            );
            ui.checkbox(
                &mut self.summary_by_program,
                lang.pick("按程序汇总", "Group by program"),
            );
        });

        if self.connections_error.is_some() {
            design::empty(ui, lang.text(Text::ConnectionsEmpty));
            return;
        }
        if self.connections.is_empty() {
            design::empty(ui, lang.text(Text::ConnectionsEmpty));
            return;
        }

        let filter = ConnectionFilter {
            search: self.connection_search.clone(),
            hide_loopback: self.hide_loopback,
            hide_listening: self.hide_listening,
            hide_closed: self.hide_closed,
            sort: self.sort_column,
            ascending: self.sort_ascending,
        };
        let mut filtered = filtered_connections(&self.connections, &filter);
        if self.sort_column == Some(SortColumn::Sign) {
            filtered.sort_by(|a, b| {
                let left = signature_cell_text(&signatures, &a.process.path, lang);
                let right = signature_cell_text(&signatures, &b.process.path, lang);
                let ord = left.cmp(right);
                if self.sort_ascending {
                    ord
                } else {
                    ord.reverse()
                }
            });
        }
        if filtered.is_empty() {
            design::empty(ui, lang.text(Text::ConnectionsNoMatch));
            return;
        }

        let raw_sort_column = self.sort_column;
        let raw_sort_ascending = self.sort_ascending;
        let summary_sort_column = self.summary_sort_column;
        let summary_sort_ascending = self.summary_sort_ascending;

        let summary_mode = self.summary_by_program;
        let active_columns = active_connection_columns(summary_mode, self.connection_columns);
        let column_widths = connection_column_widths(
            &active_columns,
            table_fit_width(view_width, ui.spacing().scroll.allocated_width()),
            cell_margin_x,
        );

        if summary_mode {
            let mut summaries = summarize_connections(&filtered);
            sort_summaries(
                &mut summaries,
                summary_sort_column,
                summary_sort_ascending,
                |summary| summary_sign_sort_key(summary, &signatures, lang),
            );
            egui::ScrollArea::horizontal()
                .id_salt("connections_summary_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut table = egui_extras::TableBuilder::new(ui)
                        .id_salt("connections_summary_table")
                        .striped(false)
                        .resizable(true)
                        .auto_shrink([false, false])
                        .sense(egui::Sense::click())
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                    for (_, width) in &column_widths {
                        table = table.column(
                            egui_extras::Column::initial(*width)
                                .at_least(*width)
                                .clip(true),
                        );
                    }
                    table
                        .header(28.0, |mut header| {
                            for (column, _) in &column_widths {
                                header.col(|ui| match column {
                                    ConnectionColumn::Process => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnProcess),
                                        lang,
                                        SummarySortColumn::Process,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Pid => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnPid),
                                        lang,
                                        SummarySortColumn::Pid,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Connections => sortable_header(
                                        ui,
                                        lang.text(Text::ConnectionsCount),
                                        lang,
                                        SummarySortColumn::Connections,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Remote => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnRemote),
                                        lang,
                                        SummarySortColumn::Remote,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::State => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnState),
                                        lang,
                                        SummarySortColumn::State,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Sign => sortable_header(
                                        ui,
                                        lang.pick("签名", "Sign"),
                                        lang,
                                        SummarySortColumn::Sign,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Path => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnPath),
                                        lang,
                                        SummarySortColumn::Path,
                                        summary_sort_column,
                                        summary_sort_ascending,
                                        &mut pending_summary_sort,
                                    ),
                                    ConnectionColumn::Local => {}
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(32.0, summaries.len(), |mut row| {
                                let summary = &summaries[row.index()];
                                for (column, _) in &column_widths {
                                    match column {
                                        ConnectionColumn::Process => row.col(|ui| {
                                            let response = ui.add(
                                                egui::Label::new(&summary.process_name)
                                                    .show_tooltip_when_elided(false),
                                            );
                                            if let Some(company) =
                                                company_tooltip(&summary.path, &companies)
                                            {
                                                response.hover_tip(company);
                                            }
                                        }),
                                        ConnectionColumn::Pid => row.col(|ui| {
                                            ui.label(design::mono(summary.pid_text()));
                                        }),
                                        ConnectionColumn::Connections => row.col(|ui| {
                                            ui.label(design::mono(
                                                summary.connection_count.to_string(),
                                            ));
                                        }),
                                        ConnectionColumn::Remote => row.col(|ui| {
                                            let text = summary.remote_endpoints.join(", ");
                                            ui.label(design::mono(if text.is_empty() {
                                                "—"
                                            } else {
                                                text.as_str()
                                            }));
                                        }),
                                        ConnectionColumn::State => row.col(|ui| {
                                            let tone = if summary.established_count > 0 {
                                                design::Tone::Ok
                                            } else {
                                                design::Tone::Mute
                                            };
                                            design::chip(ui, &summary.state_text(), tone);
                                        }),
                                        ConnectionColumn::Sign => row.col(|ui| {
                                            let text = signature_cell_text(
                                                &signatures,
                                                &summary.path,
                                                lang,
                                            );
                                            design::chip(ui, text, sign_tone(text, lang));
                                        }),
                                        ConnectionColumn::Path => row.col(|ui| {
                                            let path = if summary.path.is_empty() {
                                                "—"
                                            } else {
                                                summary.path.as_str()
                                            };
                                            design::hover_label(ui, design::mono(path));
                                        }),
                                        ConnectionColumn::Local => row.col(|_ui| {}),
                                    };
                                }
                                let response = row.response();
                                connection_row_context_menu(
                                    &response,
                                    &summary.path,
                                    summary_context_target_ip(summary).as_deref(),
                                    None,
                                    lang,
                                    &mut pending,
                                    &mut open_editor,
                                );
                            });
                        });
                });
        } else {
            egui::ScrollArea::horizontal()
                .id_salt("connections_raw_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut table = egui_extras::TableBuilder::new(ui)
                        .id_salt("connections_raw_table")
                        .striped(false)
                        .resizable(true)
                        .auto_shrink([false, false])
                        .sense(egui::Sense::click())
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                    for (_, width) in &column_widths {
                        table = table.column(
                            egui_extras::Column::initial(*width)
                                .at_least(*width)
                                .clip(true),
                        );
                    }
                    table
                        .header(28.0, |mut header| {
                            for (column, _) in &column_widths {
                                header.col(|ui| match column {
                                    ConnectionColumn::Process => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnProcess),
                                        lang,
                                        SortColumn::Process,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Pid => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnPid),
                                        lang,
                                        SortColumn::Pid,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Local => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnLocal),
                                        lang,
                                        SortColumn::Local,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Remote => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnRemote),
                                        lang,
                                        SortColumn::Remote,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::State => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnState),
                                        lang,
                                        SortColumn::State,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Sign => sortable_header(
                                        ui,
                                        lang.pick("签名", "Sign"),
                                        lang,
                                        SortColumn::Sign,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Path => sortable_header(
                                        ui,
                                        lang.text(Text::ColumnPath),
                                        lang,
                                        SortColumn::Path,
                                        raw_sort_column,
                                        raw_sort_ascending,
                                        &mut pending_raw_sort,
                                    ),
                                    ConnectionColumn::Connections => {}
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(32.0, filtered.len(), |mut row| {
                                let conn = filtered[row.index()];
                                for (column, _) in &column_widths {
                                    match column {
                                        ConnectionColumn::Process => row.col(|ui| {
                                            let process_name =
                                                if conn.process.process_name.is_empty() {
                                                    lang.text(Text::ProtectedProcess)
                                                } else {
                                                    conn.process.process_name.as_str()
                                                };
                                            let response = ui.add(
                                                egui::Label::new(process_name)
                                                    .show_tooltip_when_elided(false),
                                            );
                                            if let Some(company) =
                                                company_tooltip(&conn.process.path, &companies)
                                            {
                                                response.hover_tip(company);
                                            } else if conn.process.path.trim().is_empty() {
                                                response.hover_tip(lang.pick(
                                                    "系统或受保护进程，无法读取映像路径",
                                                    "System or protected process; image path unavailable",
                                                ));
                                            }
                                        }),
                                        ConnectionColumn::Pid => row.col(|ui| {
                                            ui.label(design::mono(conn.pid.to_string()));
                                        }),
                                        ConnectionColumn::Local => row.col(|ui| {
                                            ui.label(design::mono(conn.local.to_string()));
                                        }),
                                        ConnectionColumn::Remote => row.col(|ui| {
                                            let remote = conn.remote.to_string();
                                            remote_ip_cell(
                                                ui,
                                                lang,
                                                &remote,
                                                &conn.remote.ip().to_string(),
                                                ip_ownership_enabled,
                                                ip_ownership,
                                                ip_geo,
                                                &mut open_ip_detail,
                                            );
                                        }),
                                        ConnectionColumn::State => row.col(|ui| {
                                            design::chip(
                                                ui,
                                                tcp_state_label(conn.state, lang),
                                                state_tone(conn.state),
                                            );
                                        }),
                                        ConnectionColumn::Sign => row.col(|ui| {
                                            let text = signature_cell_text(
                                                &signatures,
                                                &conn.process.path,
                                                lang,
                                            );
                                            design::chip(ui, text, sign_tone(text, lang));
                                        }),
                                        ConnectionColumn::Path => row.col(|ui| {
                                            let path = if conn.process.path.is_empty() {
                                                "-"
                                            } else {
                                                conn.process.path.as_str()
                                            };
                                            design::hover_label(ui, design::mono(path));
                                        }),
                                        ConnectionColumn::Connections => row.col(|_ui| {}),
                                    };
                                }
                                let response = row.response();
                                connection_row_context_menu(
                                    &response,
                                    &conn.process.path,
                                    blockable_target_ip(conn.remote.ip()).as_deref(),
                                    (conn.remote.port() > 0).then_some(conn.remote.port()),
                                    lang,
                                    &mut pending,
                                    &mut open_editor,
                                );
                            });
                        });
                });
        }
        });
        if let Some(ip) = open_ip_detail {
            self.ip_detail = Some(ip);
            self.ip_detail_from_first_request = false;
        }
        if let Some((column, ascending)) = pending_summary_sort {
            self.summary_sort_column = Some(column);
            self.summary_sort_ascending = ascending;
            ui.ctx().request_repaint();
        }
        if let Some((column, ascending)) = pending_raw_sort {
            self.sort_column = Some(column);
            self.sort_ascending = ascending;
            ui.ctx().request_repaint();
        }
        if let Some(prefill) = open_editor {
            let ctx = ui.ctx().clone();
            self.open_rule_editor_from(Some(&ctx), prefill);
        }
        self.flush_actions(pending);
    }
}
