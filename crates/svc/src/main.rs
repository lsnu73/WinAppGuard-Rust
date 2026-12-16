use svc::scm::{
    install_service, run_service_dispatcher, start_service, stop_service, uninstall_service,
    DispatcherOutcome,
};
use svc::{run_console, selftest};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        None => run_default(),
        Some("--console") => run_console(),
        Some("--selftest") => selftest::run_selftest(),
        Some("--install-service") => report(install_service()),
        Some("--uninstall-service") => report(uninstall_service()),
        Some("--start-service") => report(start_service()),
        Some("--stop-service") => report(stop_service()),
        Some("--elevated-ipc") => {
            if args.len() >= 3 {
                svc::elevated_ipc::run_elevated_ipc(&args[1], &args[2])
            } else {
                eprintln!("用法: svc --elevated-ipc <请求文件> <响应文件>");
                2
            }
        }
        Some("--version") | Some("-V") => {
            println!("svc {}", env!("CARGO_PKG_VERSION"));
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

fn run_default() -> i32 {
    match run_service_dispatcher() {
        DispatcherOutcome::Finished => 0,
        DispatcherOutcome::NotUnderScm(_) => {
            println!("未在服务控制管理器下启动，回退到控制台模式。");
            run_console()
        }
        DispatcherOutcome::Failed(code) => {
            eprintln!(
                "服务分派器启动失败: Win32 错误 {code}: {}",
                std::io::Error::from_raw_os_error(code as i32)
            );
            1
        }
    }
}

fn report(result: Result<String, String>) -> i32 {
    match result {
        Ok(message) => {
            println!("{message}");
            0
        }
        Err(message) => {
            eprintln!("{message}");
            1
        }
    }
}

fn print_usage() {
    println!("WinAppGuard 服务 {}", env!("CARGO_PKG_VERSION"));
    println!("用法: svc [选项]");
    println!("  (无参数)             以 Windows 服务方式运行；非 SCM 启动时回退控制台模式");
    println!("  --console            前台控制台模式运行");
    println!("  --selftest           使用临时目录与独立管道执行 P0 自检");
    println!("  --install-service    安装 Windows 服务（需管理员）");
    println!("  --uninstall-service  卸载 Windows 服务（需管理员）");
    println!("  --start-service      启动 Windows 服务（需管理员）");
    println!("  --stop-service       停止 Windows 服务（需管理员）");
    println!("  --elevated-ipc <请求文件> <响应文件>  提权助手：读取请求并经控制面发送");
    println!("  --version            显示版本");
    println!("  --help               显示本帮助");
}
