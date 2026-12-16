mod app;
mod autostart;
mod elevation;
mod i18n;
mod new_programs;
mod p1;
mod refresh;
mod theme;
mod tray;

use contracts::PipeClient;
use corelib::{scan_tcp_connections_with_cache, AppPaths, ProcessPathCache, SingleInstance};
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        None => run_gui(false),
        Some("--autostart") => run_gui(true),
        Some("--check") => run_check(),
        Some("--version") | Some("-V") => {
            println!("ui {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some("--help") | Some("-h") => {
            print_usage();
            0
        }
        Some(other) => {
            eprintln!("未知参数: {other}");
            print_usage();
            2
        }
    };
    std::process::exit(code);
}

fn run_gui(start_hidden: bool) -> i32 {
    let _guard = match SingleInstance::acquire("WinAppGuard.UI") {
        Ok(guard) => guard,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            eprintln!("WinAppGuard 界面已在运行。");
            return 2;
        }
        Err(err) => {
            eprintln!("创建单实例互斥体失败: {err}");
            return 1;
        }
    };

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([900.0, 600.0])
            .with_title("WinAppGuard"),
        ..Default::default()
    };
    match eframe::run_native(
        "WinAppGuard",
        options,
        Box::new(move |cc| Ok(Box::new(app::WagApp::new(cc, start_hidden)))),
    ) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("界面启动失败: {err}");
            1
        }
    }
}

fn run_check() -> i32 {
    let paths = AppPaths::from_env();
    println!("界面数据目录: {}", paths.local_data_dir().display());
    println!("服务数据目录: {}", paths.service_data_dir().display());
    println!("界面设置文件: {}", paths.ui_settings_file().display());

    match theme::preferred_font_path() {
        Some(path) => println!("中文字体: {path}"),
        None => println!("中文字体: 未找到系统自带中文字体，将使用默认字体回退"),
    }

    match PipeClient::new().status(Duration::from_millis(500)) {
        Ok(status) => println!(
            "服务在线: {} {} (uptime={} ms, modules={})",
            status.service_name,
            status.service_version,
            status.uptime_ms,
            status.modules.len()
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

fn print_usage() {
    println!("WinAppGuard 界面 {}", env!("CARGO_PKG_VERSION"));
    println!("用法: ui [选项]");
    println!("  (无参数)   启动 egui 界面");
    println!("  --autostart 由开机自启拉起（与无参数相同）");
    println!("  --check    无窗口自检（路径、字体、服务连通性、TCP 扫描）");
    println!("  --version  显示版本");
    println!("  --help     显示本帮助");
}
