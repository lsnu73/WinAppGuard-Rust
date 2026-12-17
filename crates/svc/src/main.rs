use corelib::{AppPaths, FileLog};
use protected::{apply_owner_only_acl, current_user_sid, ProtectedStore};
use std::process::Command;
use std::sync::Arc;
use svc::scm::{
    install_service, run_service_dispatcher, set_service_owner_only_dacl, start_service,
    stop_service, uninstall_service, update_service_image_path, DispatcherOutcome,
};
use svc::{run_console, selftest};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        None => run_default(),
        Some("--console") => run_console(),
        Some("--selftest") => selftest::run_selftest(),
        Some("--install-service") => {
            let protected = has_flag(&args, "--protected-mode");
            report(install_with_options(protected))
        }
        Some("--uninstall-service") => {
            let keep_data = has_flag(&args, "--keep-data");
            report(uninstall_with_options(keep_data))
        }
        Some("--repair") => report(repair_installation()),
        Some("--rotate-key") => report(rotate_owner_key()),
        Some("--reset-owner") => report(reset_owner()),
        Some("--migrate") => report(run_migration()),
        Some("--recover") => report(recover_all()),
        Some("--start-service") => report(start_service()),
        Some("--stop-service") => report(stop_service()),
        Some("--elevated-ipc") => {
            if args.len() >= 3 {
                init_global_signer_for_protected();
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

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().skip(1).any(|arg| arg == flag)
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

fn apply_protected_acls(store: &ProtectedStore, owner_sid: &str) -> Result<(), String> {
    // 目录与文件均收紧为 SYSTEM + 所有者完全控制。
    if store.root().is_dir() {
        apply_owner_only_acl(store.root(), owner_sid, true).map_err(|e| e.to_string())?;
    }
    if store.config_path().is_file() {
        apply_owner_only_acl(&store.config_path(), owner_sid, false).map_err(|e| e.to_string())?;
    }
    if store.key_path().is_file() {
        apply_owner_only_acl(&store.key_path(), owner_sid, false).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn install_with_options(protected_mode: bool) -> Result<String, String> {
    let paths = AppPaths::from_env();
    paths
        .ensure_service_dirs()
        .map_err(|e| format!("创建服务数据目录失败: {e}"))?;
    let mut messages = Vec::new();
    if protected_mode {
        let store = ProtectedStore::from_data_dir(paths.service_data_dir());
        let sid = current_user_sid().map_err(|e| e.to_string())?;
        let config = match store.load_config() {
            Ok(Some(config)) => {
                if !config.owner_sid.eq_ignore_ascii_case(&sid) {
                    return Err(format!(
                        "受保护模式配置已存在，所有者为 {}，与当前用户 {} 不一致；如需变更所有者请执行 --reset-owner。",
                        config.owner_sid, sid
                    ));
                }
                messages.push(format!(
                    "受保护模式配置已存在（所有者 {}，指纹 {}）",
                    config.owner_sid, config.key_fingerprint
                ));
                config
            }
            Ok(None) => {
                let config = store.init(&sid).map_err(|e| e.to_string())?;
                messages.push(format!(
                    "已初始化受保护模式（所有者 {}，指纹 {}）",
                    config.owner_sid, config.key_fingerprint
                ));
                config
            }
            Err(err) => {
                return Err(format!(
                    "受保护模式配置损坏（{err}）；请先执行 --reset-owner 重建所有者密钥。"
                ));
            }
        };
        apply_protected_acls(&store, &config.owner_sid)?;
        messages.push("已应用受保护模式目录/文件 ACL".to_string());
        let service_msg = install_service()?;
        messages.push(service_msg);
        set_service_owner_only_dacl(&config.owner_sid)?;
        messages.push(format!(
            "已设置服务 DACL 仅允许 SYSTEM 与所有者 {}",
            config.owner_sid
        ));
    } else {
        messages.push(install_service()?);
    }
    Ok(messages.join("\n"))
}

fn repair_installation() -> Result<String, String> {
    let paths = AppPaths::from_env();
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    let mut messages = Vec::new();
    match store.load_config() {
        Ok(Some(config)) => {
            let sid = current_user_sid().map_err(|e| e.to_string())?;
            if config.owner_sid.eq_ignore_ascii_case(&sid) {
                messages.push(format!(
                    "受保护模式配置有效（所有者 {}，保留原密钥指纹 {}）",
                    config.owner_sid, config.key_fingerprint
                ));
            } else {
                messages.push(format!(
                    "提示：当前用户 {} 不是受保护模式所有者 {}；将保留现有所有者与密钥，仅继续修复服务。",
                    sid, config.owner_sid
                ));
            }
            match apply_protected_acls(&store, &config.owner_sid) {
                Ok(()) => messages.push("已应用受保护模式目录/文件 ACL".to_string()),
                Err(err) => messages.push(format!(
                    "提示：受保护模式 ACL 应用失败（可能需要所有者或管理员权限）: {err}"
                )),
            }
            match update_service_image_path() {
                Ok(msg) => messages.push(msg),
                Err(err) if err.contains("未安装") => {
                    messages.push(format!("服务未安装，重新安装: {}", install_service()?));
                }
                Err(err) => return Err(err),
            }
            match set_service_owner_only_dacl(&config.owner_sid) {
                Ok(msg) => messages.push(msg),
                Err(err) => messages.push(format!("提示：服务 DACL 设置失败: {err}")),
            }
        }
        Ok(None) => {
            messages.push("未启用受保护模式；仅修复服务注册与二进制路径".to_string());
            match update_service_image_path() {
                Ok(msg) => messages.push(msg),
                Err(err) if err.contains("未安装") => {
                    messages.push(format!("服务未安装，重新安装: {}", install_service()?));
                }
                Err(err) => return Err(err),
            }
        }
        Err(err) => {
            return Err(format!(
                "受保护模式配置损坏（{err}）；请先执行 --reset-owner 重建所有者密钥后再修复。"
            ));
        }
    }
    Ok(messages.join("\n"))
}

fn rotate_owner_key() -> Result<String, String> {
    let paths = AppPaths::from_env();
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    let config = store
        .load_config()
        .map_err(|e| format!("读取受保护模式配置失败: {e}"))?
        .ok_or_else(|| {
            "受保护模式未初始化，请先执行 --install-service --protected-mode。".to_string()
        })?;
    let sid = current_user_sid().map_err(|e| e.to_string())?;
    if !config.owner_sid.eq_ignore_ascii_case(&sid) {
        return Err(format!(
            "当前用户 {} 不是受保护模式所有者 {}，拒绝轮换密钥。",
            sid, config.owner_sid
        ));
    }
    let rotated = store.rotate_key(&sid).map_err(|e| e.to_string())?;
    apply_protected_acls(&store, &rotated.owner_sid)?;
    let mut messages = vec![format!(
        "密钥已轮换：新指纹 {}（所有者 {}）",
        rotated.key_fingerprint, rotated.owner_sid
    )];
    // 若服务正在运行，尝试重启使新密钥生效（best effort）。
    if stop_service().is_ok() {
        match start_service() {
            Ok(msg) => messages.push(format!("服务已重启: {msg}")),
            Err(err) => messages.push(format!("提示：服务重启失败，请手动重启服务: {err}")),
        }
    } else {
        messages
            .push("提示：服务未运行或无法停止，若服务在运行请手动重启以加载新密钥。".to_string());
    }
    Ok(messages.join("\n"))
}

fn reset_owner() -> Result<String, String> {
    let paths = AppPaths::from_env();
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    let sid = current_user_sid().map_err(|e| e.to_string())?;
    let config = store.reset_owner(&sid).map_err(|e| e.to_string())?;
    apply_protected_acls(&store, &config.owner_sid)?;
    let mut messages = vec![format!(
        "已将受保护模式所有者重置为 {}，新密钥指纹 {}",
        config.owner_sid, config.key_fingerprint
    )];
    match set_service_owner_only_dacl(&config.owner_sid) {
        Ok(msg) => messages.push(msg),
        Err(err) => messages.push(format!(
            "提示：服务 DACL 重建失败（可能尚未安装或非管理员）: {err}"
        )),
    }
    Ok(messages.join("\n"))
}

fn cleanup_wfp(messages: &mut Vec<String>) {
    match wfp::WfpEngine::open(false) {
        Ok(engine) => {
            match engine.delete_all_our_filters() {
                Ok(count) => messages.push(format!("已清理 WFP 过滤器 {count} 条")),
                Err(err) => messages.push(format!("提示：清理 WFP 过滤器失败: {err}")),
            }
            match engine.delete_sublayer() {
                Ok(()) => messages.push("已删除 WFP 子层".to_string()),
                Err(err) => messages.push(format!("提示：删除 WFP 子层失败: {err}")),
            }
        }
        Err(err) => messages.push(format!("提示：无法打开 WFP 引擎，跳过 WFP 清理: {err}")),
    }
}

fn remove_run_entry(messages: &mut Vec<String>) {
    let output = Command::new("reg")
        .args([
            "delete",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "WinAppGuard",
            "/f",
        ])
        .output();
    match output {
        Ok(out) if out.status.success() => {
            messages.push("已移除 HKCU Run 启动项 WinAppGuard".to_string());
        }
        Ok(_) => messages.push("HKCU Run 启动项 WinAppGuard 不存在或已移除".to_string()),
        Err(err) => messages.push(format!("提示：移除 HKCU Run 启动项失败: {err}")),
    }
}

fn uninstall_with_options(keep_data: bool) -> Result<String, String> {
    let paths = AppPaths::from_env();
    let mut messages = Vec::new();
    let mut fatal: Option<String> = None;

    let _ = stop_service();
    match uninstall_service() {
        Ok(msg) => messages.push(msg),
        Err(err) if err.contains("未安装") => messages.push(err),
        Err(err) => {
            messages.push(format!("卸载服务失败: {err}"));
            fatal = Some(err);
        }
    }
    cleanup_wfp(&mut messages);

    // 密钥与受保护模式配置始终删除（即使 --keep-data）。
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    match store.remove() {
        Ok(true) => messages.push("已删除受保护模式配置与所有者密钥".to_string()),
        Ok(false) => messages.push("受保护模式未初始化，无需删除密钥".to_string()),
        Err(err) => messages.push(format!("提示：删除受保护模式配置/密钥失败: {err}")),
    }

    if keep_data {
        messages.push(format!(
            "已保留数据目录: {} 与 {}",
            paths.service_data_dir().display(),
            paths.local_data_dir().display()
        ));
    } else {
        match std::fs::remove_dir_all(paths.service_data_dir()) {
            Ok(()) => messages.push(format!(
                "已删除服务数据目录 {}",
                paths.service_data_dir().display()
            )),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                messages.push("服务数据目录不存在".to_string());
            }
            Err(err) => messages.push(format!("提示：删除服务数据目录失败（可能仍有残留）: {err}")),
        }
        match std::fs::remove_dir_all(paths.local_data_dir()) {
            Ok(()) => messages.push(format!(
                "已删除界面数据目录 {}",
                paths.local_data_dir().display()
            )),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                messages.push("界面数据目录不存在".to_string());
            }
            Err(err) => messages.push(format!("提示：删除界面数据目录失败（可能仍有残留）: {err}")),
        }
        remove_run_entry(&mut messages);
    }

    if let Some(err) = fatal {
        return Err(format!("{}\n{err}", messages.join("\n")));
    }
    Ok(messages.join("\n"))
}

fn run_migration() -> Result<String, String> {
    let paths = AppPaths::from_env();
    let _ = paths.ensure_service_dirs();
    let log = FileLog::new("service", paths.service_logs_dir(), 14);
    let report = svc::migration::run_legacy_migration(&paths, &log);
    let mut lines = vec![format!(
        "旧数据迁移完成：migrated={} skipped={} failed={}",
        report.migrated, report.skipped, report.failed
    )];
    for detail in &report.details {
        lines.push(format!("  - {detail}"));
    }
    Ok(lines.join("\n"))
}

fn recover_all() -> Result<String, String> {
    let paths = AppPaths::from_env();
    let mut messages = Vec::new();
    let _ = stop_service();
    match uninstall_service() {
        Ok(msg) => messages.push(msg),
        Err(err) => messages.push(format!("提示：删除服务跳过: {err}")),
    }
    cleanup_wfp(&mut messages);
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    match store.remove() {
        Ok(true) => messages.push("已删除受保护模式配置与所有者密钥".to_string()),
        Ok(false) => messages.push("受保护模式未初始化".to_string()),
        Err(err) => messages.push(format!("提示：删除受保护模式配置/密钥失败: {err}")),
    }
    for dir in [
        paths.service_data_dir().to_path_buf(),
        paths.local_data_dir().to_path_buf(),
    ] {
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => messages.push(format!("已删除数据目录 {}", dir.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                messages.push(format!("数据目录不存在: {}", dir.display()));
            }
            Err(err) => messages.push(format!(
                "提示：删除数据目录失败（可能仍有残留）{}: {err}",
                dir.display()
            )),
        }
    }
    remove_run_entry(&mut messages);
    Ok(format!("恢复完成：\n{}", messages.join("\n")))
}

fn init_global_signer_for_protected() {
    let paths = AppPaths::from_env();
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    if matches!(store.load_config(), Ok(Some(_))) {
        if let Ok(signer) = store.signer() {
            contracts::set_global_signer(Some(
                Arc::new(signer) as Arc<dyn contracts::RequestSigner>
            ));
        }
    }
}

fn print_usage() {
    println!("WinAppGuard 服务 {}", env!("CARGO_PKG_VERSION"));
    println!("用法: svc [选项]");
    println!("  (无参数)             以 Windows 服务方式运行；非 SCM 启动时回退控制台模式");
    println!("  --console            前台控制台模式运行");
    println!("  --selftest           使用临时目录与独立管道执行自检");
    println!("  --install-service [--protected-mode]  安装 Windows 服务（需管理员）");
    println!("  --uninstall-service [--keep-data]    卸载服务、清理 WFP 与所有者密钥（需管理员）");
    println!("  --repair             修复/更新服务注册路径（保留数据与密钥，需管理员）");
    println!("  --rotate-key         轮换受保护模式所有者密钥（当前用户须为所有者）");
    println!("  --reset-owner        重置受保护模式所有者与密钥（需所有者/管理员）");
    println!("  --migrate            迁移旧版审计日志与规则导出数据");
    println!("  --recover            清理本程序留下的服务/WFP/数据（需管理员）");
    println!("  --start-service      启动 Windows 服务（需管理员）");
    println!("  --stop-service       停止 Windows 服务（需管理员）");
    println!("  --elevated-ipc <请求文件> <响应文件>  提权助手：读取请求并经控制面发送");
    println!("  --version            显示版本");
    println!("  --help               显示本帮助");
}
