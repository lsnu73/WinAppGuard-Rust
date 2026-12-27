// 发布版使用 GUI 子系统，避免从资源管理器或快捷方式启动时弹出控制台窗口；
// 调试版保留控制台方便命令行排查。CLI 参数模式在 release 下按需附加父控制台。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod autostart;
mod cli;
mod design;
mod download;
mod elevation;
mod file_dialog;
mod i18n;
mod icon;
mod ip_geo;
mod ip_ownership;
mod p1;
mod refresh;
mod shell_ops;
mod theme;
mod tray;
mod update;

use contracts::PipeClient;
use corelib::{scan_tcp_connections_with_cache, AppPaths, ProcessPathCache, SingleInstance};
use protected::ProtectedStore;
use std::sync::Arc;
use std::time::Duration;

/// 启动时检测到的受保护模式状态（供界面设置页、`--check` 与 CLI 使用）。
#[derive(Debug, Clone, Default)]
pub struct ProtectedBootInfo {
    pub configured: bool,
    pub owner_sid: Option<String>,
    pub key_fingerprint: Option<String>,
    pub created_unix_ms: Option<i64>,
    pub signer_ready: bool,
    pub error: Option<String>,
}

pub(crate) fn init_protected_mode(paths: &AppPaths) -> ProtectedBootInfo {
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    match store.load_config() {
        Ok(Some(config)) => match store.signer() {
            Ok(signer) => {
                contracts::set_global_signer(Some(Arc::new(signer)));
                ProtectedBootInfo {
                    configured: true,
                    owner_sid: Some(config.owner_sid),
                    key_fingerprint: Some(config.key_fingerprint),
                    created_unix_ms: Some(config.created_unix_ms),
                    signer_ready: true,
                    error: None,
                }
            }
            Err(err) => {
                contracts::set_global_signer(None);
                ProtectedBootInfo {
                    configured: true,
                    owner_sid: Some(config.owner_sid),
                    key_fingerprint: Some(config.key_fingerprint),
                    created_unix_ms: Some(config.created_unix_ms),
                    signer_ready: false,
                    error: Some(err.to_string()),
                }
            }
        },
        Ok(None) => {
            contracts::set_global_signer(None);
            ProtectedBootInfo {
                configured: false,
                signer_ready: false,
                ..Default::default()
            }
        }
        Err(err) => {
            contracts::set_global_signer(None);
            ProtectedBootInfo {
                configured: false,
                signer_ready: false,
                error: Some(err.to_string()),
                ..Default::default()
            }
        }
    }
}

/// GUI 子系统进程从终端启动 CLI 模式时，附加父进程控制台以显示输出；
/// stdout 已被重定向（管道/文件）时保持原句柄不动。
#[cfg(all(windows, not(debug_assertions)))]
fn attach_parent_console_for_cli() {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
    };
    // SAFETY: 仅查询标准输出句柄并在缺失时附加父控制台，不接管或关闭句柄。
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(not(all(windows, not(debug_assertions))))]
fn attach_parent_console_for_cli() {}

/// 托盘“以管理员身份运行”拉起的调试版控制台子系统进程会新建控制台窗口，
/// 启动后立即隐藏它，只保留主界面窗口。
#[cfg(windows)]
fn hide_console_window() {
    use windows_sys::Win32::System::Console::GetConsoleWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};
    // SAFETY: 仅查询并隐藏当前进程的控制台窗口；无控制台时返回空句柄。
    unsafe {
        let hwnd = GetConsoleWindow();
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_HIDE);
        }
    }
}

#[cfg(not(windows))]
fn hide_console_window() {}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let restart_elevated = args.first().map(String::as_str) == Some("--elevated-restart");
    if restart_elevated {
        hide_console_window();
    }
    let gui_launch =
        args.is_empty() || args.first().map(String::as_str) == Some("--autostart") || restart_elevated;
    if !gui_launch {
        attach_parent_console_for_cli();
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{}", cli::usage_text_lang(cli::lang_hint(&args)));
        std::process::exit(0);
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("ui {}", env!("CARGO_PKG_VERSION"));
        std::process::exit(0);
    }
    let paths = AppPaths::from_env();
    let run_as_admin_setting = app::settings_run_as_admin_enabled(&paths);
    let code = match args.first().map(String::as_str) {
        None => {
            let boot = init_protected_mode(&paths);
            run_gui(false, boot, false, run_as_admin_setting)
        }
        Some("--autostart") => {
            let boot = init_protected_mode(&paths);
            run_gui(true, boot, false, false)
        }
        Some("--elevated-restart") => {
            let boot = init_protected_mode(&paths);
            run_gui(false, boot, true, false)
        }
        Some("--check") => {
            let boot = init_protected_mode(&paths);
            run_check(&paths, &boot)
        }
        Some(_) => {
            let boot = init_protected_mode(&paths);
            cli::run(&args, &paths, &boot)
        }
    };
    std::process::exit(code);
}

fn should_auto_elevate(
    start_hidden: bool,
    elevated: bool,
    signer_ready: bool,
    run_as_admin: bool,
) -> bool {
    // 仅当用户显式开启“以后启动时以管理员身份运行”才在启动时提权；
    // 后台自启与受保护模式所有者保持当前权限。
    run_as_admin && !start_hidden && !elevated && !signer_ready
}

fn acquire_ui_single_instance(wait_for_previous: bool) -> Result<SingleInstance, i32> {
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    loop {
        match SingleInstance::acquire("WinAppGuard.UI") {
            Ok(guard) => return Ok(guard),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                if wait_for_previous && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                eprintln!("WinAppGuard 界面已在运行。");
                return Err(2);
            }
            Err(err) => {
                eprintln!("创建单实例互斥体失败: {err}");
                return Err(1);
            }
        }
    }
}

fn run_gui(
    start_hidden: bool,
    protected_info: ProtectedBootInfo,
    wait_for_previous: bool,
    run_as_admin: bool,
) -> i32 {
    if should_auto_elevate(
        start_hidden || wait_for_previous,
        protected::is_current_process_elevated(),
        protected_info.signer_ready,
        run_as_admin,
    ) {
        // 先占用单实例互斥体确认没有已运行实例，避免重复启动时仍弹 UAC。
        match acquire_ui_single_instance(false) {
            Ok(guard) => {
                drop(guard);
                if elevation::relaunch_self_elevated().is_ok() {
                    return 0;
                }
            }
            Err(code) => return code,
        }
    }
    let _guard = match acquire_ui_single_instance(wait_for_previous) {
        Ok(guard) => guard,
        Err(code) => return code,
    };

    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([900.0, 600.0])
        .with_transparent(false)
        .with_title("WinAppGuard");
    if let Some(icon) = icon::window_icon_data() {
        viewport = viewport.with_icon(Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    match eframe::run_native(
        "WinAppGuard",
        options,
        Box::new(move |cc| Ok(Box::new(app::WagApp::new(cc, start_hidden, protected_info)))),
    ) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("界面启动失败: {err}");
            1
        }
    }
}

fn run_check(paths: &AppPaths, protected_info: &ProtectedBootInfo) -> i32 {
    println!("界面数据目录: {}", paths.local_data_dir().display());
    println!("服务数据目录: {}", paths.service_data_dir().display());
    println!("界面设置文件: {}", paths.ui_settings_file().display());

    match theme::preferred_font_path() {
        Some(path) => println!("中文字体: {path}"),
        None => println!("中文字体: 未找到系统自带中文字体，将使用默认字体回退"),
    }

    if protected_info.configured {
        println!("受保护模式: 已配置");
        if let Some(owner) = &protected_info.owner_sid {
            println!("受保护模式所有者: {owner}");
        }
        if let Some(fingerprint) = &protected_info.key_fingerprint {
            println!("受保护模式密钥指纹: {fingerprint}");
        }
    } else {
        println!("受保护模式: 未配置");
    }
    if protected_info.signer_ready {
        println!("请求签名器: 可用");
    } else if let Some(err) = &protected_info.error {
        println!("请求签名器: 不可用（{err}）");
    } else {
        println!("请求签名器: 未启用");
    }

    match PipeClient::new().status(Duration::from_millis(500)) {
        Ok(status) => println!(
            "服务在线: {} {} (uptime={} ms, modules={}, protected={})",
            status.service_name,
            status.service_version,
            status.uptime_ms,
            status.modules.len(),
            status.protected_mode
        ),
        Err(err) => println!("服务不可用: {err}"),
    }

    let mut cache = ProcessPathCache::new();
    match scan_tcp_connections_with_cache(&mut cache) {
        Ok(connections) => println!("TCP 连接扫描成功: {} 条", connections.len()),
        Err(err) => {
            eprintln!("TCP 连接扫描失败: {err}");
            return 1;
        }
    }

    println!("UI CHECK OK");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_elevation_requires_setting_and_skips_hidden_protected_and_elevated() {
        assert!(should_auto_elevate(false, false, false, true));
        assert!(!should_auto_elevate(false, false, false, false));
        assert!(!should_auto_elevate(true, false, false, true));
        assert!(!should_auto_elevate(false, true, false, true));
        assert!(!should_auto_elevate(false, false, true, true));
    }
}
