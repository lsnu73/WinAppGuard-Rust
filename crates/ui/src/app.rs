use crate::i18n::{Lang, Text};
use crate::refresh::{RefreshTask, UiRefreshScheduler};
use crate::theme;
use contracts::{ModuleState, PipeClient, StatusPayload, PROTOCOL_VERSION};
use corelib::{AppPaths, JsonStateFile, ProcessPathCache, TcpConnection};
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

const SETTINGS_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum UiPage {
    Connections,
    Traffic,
    Protection,
    Blocklist,
    StrictWhitelist,
    Logs,
    Dns,
    Ids,
    Settings,
}

impl UiPage {
    const ALL: [UiPage; 9] = [
        UiPage::Connections,
        UiPage::Traffic,
        UiPage::Protection,
        UiPage::Blocklist,
        UiPage::StrictWhitelist,
        UiPage::Logs,
        UiPage::Dns,
        UiPage::Ids,
        UiPage::Settings,
    ];

    fn title(self, lang: Lang) -> &'static str {
        lang.text(match self {
            UiPage::Connections => Text::NavConnections,
            UiPage::Traffic => Text::NavTraffic,
            UiPage::Protection => Text::NavProtection,
            UiPage::Blocklist => Text::NavBlocklist,
            UiPage::StrictWhitelist => Text::NavStrictWhitelist,
            UiPage::Logs => Text::NavLogs,
            UiPage::Dns => Text::NavDns,
            UiPage::Ids => Text::NavIds,
            UiPage::Settings => Text::NavSettings,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct UiSettings {
    language: String,
    dark: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            language: Lang::Zh.code().to_string(),
            dark: true,
        }
    }
}

enum ServiceState {
    Connecting,
    Online(StatusPayload),
    Offline(String),
}

struct StatusMsg {
    result: Result<StatusPayload, String>,
}

struct ConnMsg {
    result: Result<Vec<TcpConnection>, String>,
    cache: ProcessPathCache,
    elapsed_ms: u64,
}

pub struct WagApp {
    paths: AppPaths,
    lang: Lang,
    dark: bool,
    page: UiPage,
    settings_store: JsonStateFile<UiSettings>,
    scheduler: UiRefreshScheduler,
    started: Instant,
    service: ServiceState,
    status_tx: Sender<StatusMsg>,
    status_rx: Receiver<StatusMsg>,
    conn_tx: Sender<ConnMsg>,
    conn_rx: Receiver<ConnMsg>,
    path_cache: ProcessPathCache,
    connections: Vec<TcpConnection>,
    connections_error: Option<String>,
    connection_search: String,
    last_scan_duration_ms: Option<u64>,
}

impl WagApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let paths = AppPaths::from_env();
        let _ = paths.ensure_local_dirs();

        let settings_store = JsonStateFile::new(paths.ui_settings_file(), SETTINGS_SCHEMA);
        let loaded: UiSettings = settings_store
            .load()
            .ok()
            .flatten()
            .map(|outcome| outcome.value)
            .unwrap_or_default();
        let lang = Lang::from_code(&loaded.language);
        let dark = loaded.dark;

        theme::install_fonts(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx, dark);

        let (status_tx, status_rx) = mpsc::channel();
        let (conn_tx, conn_rx) = mpsc::channel();

        Self {
            paths,
            lang,
            dark,
            page: UiPage::Connections,
            settings_store,
            scheduler: UiRefreshScheduler::new(true),
            started: Instant::now(),
            service: ServiceState::Connecting,
            status_tx,
            status_rx,
            conn_tx,
            conn_rx,
            path_cache: ProcessPathCache::new(),
            connections: Vec::new(),
            connections_error: None,
            connection_search: String::new(),
            last_scan_duration_ms: None,
        }
    }

    fn t(&self, key: Text) -> &'static str {
        self.lang.text(key)
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn save_settings(&self) {
        let value = UiSettings {
            language: self.lang.code().to_string(),
            dark: self.dark,
        };
        let _ = self.settings_store.save(&value);
    }

    fn poll_background(&mut self) {
        while let Ok(msg) = self.status_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::ServiceStatus);
            self.service = match msg.result {
                Ok(payload) => ServiceState::Online(payload),
                Err(err) => ServiceState::Offline(err),
            };
        }
        while let Ok(msg) = self.conn_rx.try_recv() {
            self.scheduler.mark_finished(RefreshTask::Connections);
            self.path_cache = msg.cache;
            self.last_scan_duration_ms = Some(msg.elapsed_ms);
            match msg.result {
                Ok(connections) => {
                    self.connections = connections;
                    self.connections_error = None;
                }
                Err(err) => self.connections_error = Some(err),
            }
        }
    }

    fn maybe_start_refresh(&mut self, now_ms: u64) {
        if self.scheduler.try_start(RefreshTask::ServiceStatus, now_ms) {
            self.spawn_status_request();
        }
        if self.page == UiPage::Connections
            && self.scheduler.try_start(RefreshTask::Connections, now_ms)
        {
            self.spawn_connections_scan();
        }
    }

    fn request_manual_refresh(&mut self, now_ms: u64) {
        if self
            .scheduler
            .force_start(RefreshTask::ServiceStatus, now_ms)
        {
            self.spawn_status_request();
        }
        if self.page == UiPage::Connections
            && self.scheduler.force_start(RefreshTask::Connections, now_ms)
        {
            self.spawn_connections_scan();
        }
    }

    fn spawn_status_request(&mut self) {
        let tx = self.status_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-status".to_string())
            .spawn(move || {
                let timeout = Duration::from_millis(800);
                let result = PipeClient::new()
                    .status(timeout)
                    .map_err(|err| err.to_string());
                let _ = tx.send(StatusMsg { result });
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::ServiceStatus);
            self.service = ServiceState::Offline("无法创建状态查询线程".to_string());
        }
    }

    fn spawn_connections_scan(&mut self) {
        let tx = self.conn_tx.clone();
        let mut cache = std::mem::take(&mut self.path_cache);
        let spawned = std::thread::Builder::new()
            .name("ui-conn-scan".to_string())
            .spawn(move || {
                let started = Instant::now();
                let result = corelib::scan_tcp_connections_with_cache(&mut cache)
                    .map_err(|err| err.to_string());
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let _ = tx.send(ConnMsg {
                    result,
                    cache,
                    elapsed_ms,
                });
            })
            .is_ok();
        if !spawned {
            self.scheduler.mark_finished(RefreshTask::Connections);
            self.connections_error = Some("无法创建连接扫描线程".to_string());
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.heading("WinAppGuard");
            ui.separator();
            match &self.service {
                ServiceState::Online(payload) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(0x2e, 0xa0, 0x43),
                        self.t(Text::StatusOnline),
                    );
                    ui.separator();
                    ui.label(format!(
                        "{} {}",
                        self.t(Text::Uptime),
                        format_uptime(payload.uptime_ms)
                    ));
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
                    let summary = if failed > 0 {
                        format!(
                            "{} {running}/{total} ({} {failed})",
                            self.t(Text::Modules),
                            self.t(Text::Failed)
                        )
                    } else {
                        format!("{} {running}/{total}", self.t(Text::Modules))
                    };
                    let hover = payload
                        .modules
                        .iter()
                        .map(|m| format!("{}: {} - {}", m.name, m.state.as_str(), m.detail))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.label(summary).on_hover_text(hover);
                }
                ServiceState::Offline(err) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                        self.t(Text::StatusOffline),
                    )
                    .on_hover_text(err.clone());
                }
                ServiceState::Connecting => {
                    ui.colored_label(
                        egui::Color32::from_rgb(0xc9, 0x8b, 0x1f),
                        self.t(Text::StatusConnecting),
                    );
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let refresh_label = self.t(Text::Refresh);
                let auto_label = self.t(Text::AutoRefresh);
                if ui.button(refresh_label).clicked() {
                    let now = self.now_ms();
                    self.request_manual_refresh(now);
                }
                let mut auto = self.scheduler.auto_refresh();
                if ui.checkbox(&mut auto, auto_label).changed() {
                    self.scheduler.set_auto_refresh(auto);
                }
            });
        });
        ui.add_space(4.0);
    }

    fn nav_panel(&mut self, ui: &mut egui::Ui) {
        ui.add_space(8.0);
        for page in UiPage::ALL {
            if ui
                .selectable_label(self.page == page, page.title(self.lang))
                .clicked()
            {
                self.page = page;
            }
        }
        ui.add_space(16.0);
        ui.separator();
        ui.label(egui::RichText::new(format!("v{}", env!("CARGO_PKG_VERSION"))).small());
    }

    fn central_panel(&mut self, ui: &mut egui::Ui) {
        match self.page {
            UiPage::Connections => self.connections_page(ui),
            UiPage::Settings => self.settings_page(ui),
            other => self.placeholder_page(ui, other),
        }
    }

    fn placeholder_page(&mut self, ui: &mut egui::Ui, page: UiPage) {
        ui.heading(page.title(self.lang));
        ui.add_space(12.0);
        ui.label(self.t(Text::PlaceholderNote));
    }

    fn connections_page(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading(self.t(Text::NavConnections));
            ui.separator();
            ui.label(format!(
                "{} {}",
                self.t(Text::ConnectionsCount),
                self.connections.len()
            ));
            if let Some(elapsed_ms) = self.last_scan_duration_ms {
                ui.separator();
                ui.label(format!("{}: {elapsed_ms} ms", self.t(Text::LastScan)));
            }
        });
        ui.add_space(6.0);

        let search_label = self.t(Text::Search);
        let search_hint = self.t(Text::SearchHint);
        ui.horizontal(|ui| {
            ui.label(search_label);
            ui.add(
                egui::TextEdit::singleline(&mut self.connection_search)
                    .hint_text(search_hint)
                    .desired_width(360.0),
            );
        });
        ui.add_space(6.0);

        if let Some(err) = &self.connections_error {
            ui.colored_label(
                egui::Color32::from_rgb(0xd9, 0x3c, 0x3c),
                format!("TCP 连接扫描失败: {err}"),
            );
            return;
        }

        if self.connections.is_empty() {
            ui.label(self.t(Text::ConnectionsEmpty));
            return;
        }

        let filtered: Vec<&TcpConnection> = self
            .connections
            .iter()
            .filter(|conn| connection_matches(conn, &self.connection_search))
            .collect();

        if filtered.is_empty() {
            ui.label(self.t(Text::ConnectionsNoMatch));
            return;
        }

        let language = self.lang;
        let headers = [
            Text::ColumnProcess,
            Text::ColumnPid,
            Text::ColumnLocal,
            Text::ColumnRemote,
            Text::ColumnState,
            Text::ColumnPath,
        ];
        egui_extras::TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(egui_extras::Column::initial(170.0).clip(true))
            .column(egui_extras::Column::exact(64.0))
            .column(egui_extras::Column::initial(190.0).clip(true))
            .column(egui_extras::Column::initial(190.0).clip(true))
            .column(egui_extras::Column::initial(96.0).clip(true))
            .column(egui_extras::Column::remainder().clip(true))
            .header(24.0, |mut header| {
                for key in headers {
                    header.col(|ui| {
                        ui.strong(language.text(key));
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, filtered.len(), |mut row| {
                    let conn = filtered[row.index()];
                    row.col(|ui| {
                        let process_name = if conn.process.process_name.is_empty() {
                            language.text(Text::UnknownProcess)
                        } else {
                            conn.process.process_name.as_str()
                        };
                        let hover = if conn.process.path.is_empty() {
                            "-"
                        } else {
                            conn.process.path.as_str()
                        };
                        ui.label(process_name).on_hover_text(hover);
                    });
                    row.col(|ui| {
                        ui.monospace(conn.pid.to_string());
                    });
                    row.col(|ui| {
                        ui.monospace(conn.local.to_string());
                    });
                    row.col(|ui| {
                        ui.monospace(conn.remote.to_string());
                    });
                    row.col(|ui| {
                        ui.label(conn.state.as_str());
                    });
                    row.col(|ui| {
                        let path = if conn.process.path.is_empty() {
                            "-"
                        } else {
                            conn.process.path.as_str()
                        };
                        ui.label(path).on_hover_text(path);
                    });
                });
            });
    }

    fn settings_page(&mut self, ui: &mut egui::Ui) {
        let before_lang = self.lang;
        let before_dark = self.dark;

        ui.heading(self.t(Text::NavSettings));
        ui.add_space(8.0);

        let language_label = self.t(Text::Language);
        ui.horizontal(|ui| {
            ui.label(language_label);
            for lang in Lang::ALL {
                ui.radio_value(&mut self.lang, lang, lang.display_name());
            }
        });

        let theme_label = self.t(Text::Theme);
        let dark_label = self.t(Text::ThemeDark);
        let light_label = self.t(Text::ThemeLight);
        ui.horizontal(|ui| {
            ui.label(theme_label);
            ui.radio_value(&mut self.dark, true, dark_label);
            ui.radio_value(&mut self.dark, false, light_label);
        });

        if self.lang != before_lang || self.dark != before_dark {
            theme::apply(ui.ctx(), self.dark);
            self.save_settings();
        }

        ui.add_space(12.0);
        ui.separator();
        ui.heading(self.t(Text::DataPaths));
        ui.label(format!(
            "{}: {}",
            self.t(Text::ServiceDataDir),
            self.paths.service_data_dir().display()
        ));
        ui.label(format!(
            "{}: {}",
            self.t(Text::LocalDataDir),
            self.paths.local_data_dir().display()
        ));
        ui.label(format!(
            "{}: {}",
            self.t(Text::SettingsFile),
            self.settings_store.path().display()
        ));

        ui.add_space(12.0);
        ui.separator();
        ui.heading(self.t(Text::About));
        ui.label(format!(
            "ui {} · {} {PROTOCOL_VERSION}",
            env!("CARGO_PKG_VERSION"),
            self.t(Text::Protocol)
        ));
        ui.label(self.t(Text::AboutBody));
    }
}

impl eframe::App for WagApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let now_ms = self.now_ms();
        self.poll_background();
        self.maybe_start_refresh(now_ms);
        ui.ctx().request_repaint_after(Duration::from_millis(200));

        egui::Panel::top("wag_status_bar").show(ui, |ui| self.status_bar(ui));
        egui::Panel::left("wag_nav")
            .resizable(false)
            .exact_size(168.0)
            .show(ui, |ui| self.nav_panel(ui));
        egui::CentralPanel::default().show(ui, |ui| self.central_panel(ui));
    }
}

fn format_uptime(ms: u64) -> String {
    let total_secs = ms / 1000;
    let hours = total_secs / 3600;
    let minutes = (total_secs % 3600) / 60;
    let seconds = total_secs % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

fn connection_matches(conn: &TcpConnection, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let pid = conn.pid.to_string();
    conn.process
        .process_name
        .to_ascii_lowercase()
        .contains(&query)
        || conn.process.path.to_ascii_lowercase().contains(&query)
        || pid.contains(&query)
        || conn.local.to_string().contains(&query)
        || conn.remote.to_string().contains(&query)
        || conn.state.as_str().to_ascii_lowercase().contains(&query)
}

#[cfg(test)]
mod tests {
    use super::*;
    use corelib::{ProcessIdentity, TcpState};
    use std::collections::HashSet;
    use std::net::SocketAddr;

    fn sample_connection() -> TcpConnection {
        TcpConnection {
            ipv6: false,
            local: "127.0.0.1:51234".parse::<SocketAddr>().unwrap(),
            remote: "93.184.216.34:443".parse::<SocketAddr>().unwrap(),
            state: TcpState::Established,
            pid: 4321,
            process: ProcessIdentity {
                pid: 4321,
                path: r"C:\Program Files\Demo\Browser.exe".to_string(),
                process_name: "Browser.exe".to_string(),
            },
        }
    }

    #[test]
    fn uptime_formats_hours_minutes_seconds() {
        assert_eq!(format_uptime(0), "00:00:00");
        assert_eq!(format_uptime(999), "00:00:00");
        assert_eq!(format_uptime(59_999), "00:00:59");
        assert_eq!(format_uptime(60_000), "00:01:00");
        assert_eq!(format_uptime(3_661_000), "01:01:01");
        assert_eq!(format_uptime(90_061_000), "25:01:01");
    }

    #[test]
    fn connection_search_matches_all_displayed_fields() {
        let conn = sample_connection();
        assert!(connection_matches(&conn, ""));
        assert!(connection_matches(&conn, "   "));
        assert!(connection_matches(&conn, "browser"));
        assert!(connection_matches(&conn, "BROWSER.EXE"));
        assert!(connection_matches(&conn, r"program files\demo"));
        assert!(connection_matches(&conn, "4321"));
        assert!(connection_matches(&conn, "127.0.0.1"));
        assert!(connection_matches(&conn, "443"));
        assert!(connection_matches(&conn, "estab"));
        assert!(connection_matches(&conn, "ESTABLISHED"));
        assert!(!connection_matches(&conn, "firefox"));
        assert!(!connection_matches(&conn, "8080"));
    }

    #[test]
    fn settings_default_and_serde_roundtrip() {
        let defaults: UiSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.language, "zh");
        assert!(defaults.dark);

        let custom = UiSettings {
            language: "en".to_string(),
            dark: false,
        };
        let json = serde_json::to_string(&custom).unwrap();
        let parsed: UiSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.language, "en");
        assert!(!parsed.dark);
    }

    #[test]
    fn settings_persist_via_state_file() {
        let dir = std::env::temp_dir().join(format!(
            "wag-ui-settings-{}-{}",
            std::process::id(),
            corelib::clock::compact_timestamp()
        ));
        let path = dir.join("settings.json");
        let store = JsonStateFile::<UiSettings>::new(&path, SETTINGS_SCHEMA);
        let value = UiSettings {
            language: "en".to_string(),
            dark: false,
        };
        store.save(&value).unwrap();
        let loaded = store.load().unwrap().expect("settings file");
        assert_eq!(loaded.value.language, value.language);
        assert_eq!(loaded.value.dark, value.dark);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pages_have_unique_non_empty_titles_in_both_languages() {
        assert_eq!(UiPage::ALL.len(), 9);
        for lang in Lang::ALL {
            let titles: Vec<&str> = UiPage::ALL.iter().map(|p| p.title(lang)).collect();
            assert!(titles.iter().all(|t| !t.is_empty()));
            let unique: HashSet<&str> = titles.iter().copied().collect();
            assert_eq!(unique.len(), titles.len(), "{lang:?} 页签标题应唯一");
        }
    }
}
