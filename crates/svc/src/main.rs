use contracts::RequestSigner;
use corelib::{AppPaths, FileLog};
use protected::{
    apply_owner_only_acl, current_user_sid, interactive_session_sid, is_current_process_elevated,
    ProtectedError, ProtectedModeConfig, ProtectedStore,
};
use std::process::Command;
use std::sync::Arc;
use svc::scm::{
    install_service, is_service_installed, is_service_not_installed_error, reset_service_default_dacl,
    run_service_dispatcher, service_is_running, set_service_owner_only_dacl, start_service,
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
            let allow_owner_mismatch = has_flag(&args, "--allow-owner-mismatch");
            report(install_with_options(protected, allow_owner_mismatch))
        }
        Some("--uninstall-service") => {
            let keep_data = has_flag(&args, "--keep-data");
            report(uninstall_with_options(keep_data))
        }
        Some("--repair") => {
            let allow_owner_mismatch = has_flag(&args, "--allow-owner-mismatch");
            report(repair_installation(allow_owner_mismatch))
        }
        Some("--rotate-key") => report(rotate_owner_key()),
        Some("--reset-owner") => {
            let allow_owner_mismatch = has_flag(&args, "--allow-owner-mismatch");
            report(reset_owner(allow_owner_mismatch))
        }
        Some("--migrate") => report(run_migration()),
        Some("--recover") => report(recover_all()),
        Some("--start-service") => report(start_service()),
        Some("--stop-service") => report(stop_service()),
        Some("--enable-protected-mode") => report(enable_protected_mode_interactive()),
        Some("--disable-protected-mode") => report(disable_protected_mode_interactive()),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerMismatchDecision {
    Skipped,
    Match,
    MismatchDenied,
    MismatchAllowed,
}

/// 纯函数：根据交互登录账户 SID、当前（提权）账户 SID 与 --allow-owner-mismatch 判定。
fn decide_owner_mismatch(
    interactive_sid: Option<&str>,
    current_sid: &str,
    allow_mismatch: bool,
) -> OwnerMismatchDecision {
    let Some(interactive) = interactive_sid else {
        return OwnerMismatchDecision::Skipped;
    };
    if interactive.eq_ignore_ascii_case(current_sid) {
        OwnerMismatchDecision::Match
    } else if allow_mismatch {
        OwnerMismatchDecision::MismatchAllowed
    } else {
        OwnerMismatchDecision::MismatchDenied
    }
}

/// 对齐 C# `CheckOwnerMatchesInteractiveSession`：正常 UAC 下一致；
/// over-the-shoulder 时默认拒绝，必须显式 `--allow-owner-mismatch`。
fn check_owner_matches_interactive_session(allow_mismatch: bool) -> Result<Vec<String>, String> {
    let current = current_user_sid().map_err(|e| format!("无法获取当前账户 SID: {e}"))?;
    let interactive = interactive_session_sid();
    let mut messages = Vec::new();
    match decide_owner_mismatch(interactive.as_deref(), &current, allow_mismatch) {
        OwnerMismatchDecision::Skipped => {
            messages.push("提示：无法检测交互登录账户，跳过跨账户检查。".to_string());
        }
        OwnerMismatchDecision::Match => {}
        OwnerMismatchDecision::MismatchAllowed => {
            messages.push(format!(
                "检测到提权账户与当前登录账户不同：登录账户 {}，提权账户（所有者）{}；已按 --allow-owner-mismatch 继续，之后只有提权账户能使用界面/服务。",
                interactive.as_deref().unwrap_or("未知"),
                current
            ));
        }
        OwnerMismatchDecision::MismatchDenied => {
            return Err(format!(
                "检测到提权账户与当前登录账户不同：\n  登录账户：{}\n  所有者（提权账户）：{}\n默认取消。确认要让提权账户成为唯一所有者，请加 --allow-owner-mismatch 后重试。",
                interactive.as_deref().unwrap_or("未知"),
                current
            ));
        }
    }
    Ok(messages)
}

/// 本地签名自检：加载签名器并完成一次真实签名 + 用配置公钥验签。
fn local_signer_self_check(store: &ProtectedStore) -> Result<(), String> {
    let signer = store
        .signer()
        .map_err(|e| format!("加载所有者签名器失败: {e}"))?;
    let data = b"winappguard-protected-mode-local-selftest";
    let signature = signer
        .sign(data)
        .map_err(|e| format!("本地签名失败: {e}"))?;
    match store.verify_bytes(data, &signature) {
        Ok(true) => Ok(()),
        Ok(false) => Err("本地签名验证结果为 false".to_string()),
        Err(e) => Err(format!("本地签名验证失败: {e}")),
    }
}

fn rollback_install(store: &ProtectedStore, service_installed: bool) -> Vec<String> {
    let mut notes = Vec::new();
    if service_installed {
        match uninstall_service() {
            Ok(msg) => notes.push(format!("回滚：{msg}")),
            Err(err) => notes.push(format!("提示：回滚卸载服务失败: {err}")),
        }
    }
    match store.remove() {
        Ok(_) => notes.push("回滚：已删除本次新建的受保护模式配置与密钥".to_string()),
        Err(err) => notes.push(format!("提示：回滚删除受保护模式配置/密钥失败: {err}")),
    }
    notes
}

fn install_with_options(
    protected_mode: bool,
    allow_owner_mismatch: bool,
) -> Result<String, String> {
    let paths = AppPaths::from_env();
    paths
        .ensure_service_dirs()
        .map_err(|e| format!("创建服务数据目录失败: {e}"))?;
    if !protected_mode {
        return install_service();
    }

    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    let sid = current_user_sid().map_err(|e| e.to_string())?;
    let mut messages = Vec::new();

    // 已安装服务时先拒绝，避免删除现有服务正在使用的所有者密钥。
    if is_service_installed() {
        return Err(
            "服务已安装；请使用 --repair 保留现有密钥与所有者，或先执行 --uninstall-service 再重新安装。"
                .to_string(),
        );
    }
    messages.extend(check_owner_matches_interactive_session(
        allow_owner_mismatch,
    )?);

    // 首次安装强制生成全新密钥：先清理任何旧残留，绝不复用旧钥匙。
    match store.remove() {
        Ok(true) => messages
            .push("已清理旧的受保护模式残留配置与密钥（首次安装强制生成全新密钥）".to_string()),
        Ok(false) => {}
        Err(err) => {
            return Err(format!(
                "清理旧受保护模式配置/密钥失败，安装中止（未改动服务）: {err}"
            ));
        }
    }

    let config = match store.init(&sid) {
        Ok(config) => config,
        Err(err) => {
            let _ = store.remove();
            return Err(format!(
                "受保护模式密钥创建失败，安装中止（未改动服务）: {err}"
            ));
        }
    };
    messages.push(format!(
        "受保护模式：已为当前账户生成新密钥（所有者 {}，指纹 {}）",
        config.owner_sid, config.key_fingerprint
    ));

    if let Err(err) = apply_protected_acls(&store, &config.owner_sid) {
        let mut notes = rollback_install(&store, false);
        notes.push(format!("原因: {err}"));
        return Err(format!(
            "应用受保护模式 ACL 失败，安装已回滚:\n{}",
            notes.join("\n")
        ));
    }
    messages.push("已应用受保护模式目录/文件 ACL".to_string());

    match install_service() {
        Ok(msg) => messages.push(msg),
        Err(err) => {
            let mut notes = rollback_install(&store, false);
            notes.push(format!("原因: {err}"));
            return Err(format!(
                "安装服务失败，安装已回滚（未留下新密钥）:\n{}",
                notes.join("\n")
            ));
        }
    }

    if let Err(err) = set_service_owner_only_dacl(&config.owner_sid) {
        let mut notes = rollback_install(&store, true);
        notes.push(format!("原因: {err}"));
        return Err(format!(
            "设置服务 DACL 失败，安装已回滚（服务与新建密钥均已清理）:\n{}",
            notes.join("\n")
        ));
    }
    messages.push(format!(
        "已设置服务 DACL 仅允许 SYSTEM 与所有者 {}（Administrators 仅查询状态/启动/READ_CONTROL）",
        config.owner_sid
    ));

    if let Err(err) = local_signer_self_check(&store) {
        let mut notes = rollback_install(&store, true);
        notes.push(format!("原因: {err}"));
        return Err(format!(
            "受保护模式签名自检失败，安装已回滚（服务与新建密钥均已清理）:\n{}",
            notes.join("\n")
        ));
    }
    messages.push(format!(
        "受保护模式签名自检通过（指纹 {}）；服务未自动启动，可使用 --start-service 启动。",
        config.key_fingerprint
    ));

    Ok(messages.join("\n"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtectedDirState {
    MissingOrEmpty,
    Unreadable,
    HasEntries,
}

fn inspect_protected_dir(store: &ProtectedStore) -> ProtectedDirState {
    let root = store.root();
    match std::fs::metadata(root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => ProtectedDirState::MissingOrEmpty,
        Err(_) => ProtectedDirState::Unreadable,
        Ok(meta) if !meta.is_dir() => ProtectedDirState::HasEntries,
        Ok(_) => match std::fs::read_dir(root) {
            Ok(mut entries) => match entries.next() {
                Some(_) => ProtectedDirState::HasEntries,
                None => ProtectedDirState::MissingOrEmpty,
            },
            Err(_) => ProtectedDirState::Unreadable,
        },
    }
}

/// 读取配置失败的 IO 错误是否应视为“当前账户无权读取（可能不是所有者）”。
fn is_permission_error(error: &ProtectedError) -> bool {
    match error {
        ProtectedError::Io(io) => {
            io.kind() == std::io::ErrorKind::PermissionDenied
                || matches!(io.raw_os_error(), Some(5) | Some(32) | Some(33))
        }
        _ => false,
    }
}

fn rebuild_protected_for_current_account(
    store: &ProtectedStore,
    sid: &str,
    allow_owner_mismatch: bool,
    reason: &str,
) -> Result<(ProtectedModeConfig, Vec<String>), String> {
    let mut messages = match check_owner_matches_interactive_session(allow_owner_mismatch) {
        Ok(msgs) => msgs,
        Err(err) => {
            return Err(format!(
                "{err}\n受保护模式配置缺失/损坏（{reason}）；原配置/密钥文件已保留、未重建。请由所有者运行 --repair，或使用 --reset-owner。"
            ));
        }
    };
    messages.push(format!(
        "受保护模式配置缺失/损坏（{reason}），按当前账户重建所有者与密钥。"
    ));
    let config = store.reset_owner(sid).map_err(|err| {
        format!(
            "重建受保护模式配置失败（{reason}）: {err}；原文件已保留。请由所有者运行 --repair，或使用 --reset-owner。"
        )
    })?;
    messages.push(format!(
        "受保护模式：已重建配置与密钥（所有者 {}，新指纹 {}）",
        config.owner_sid, config.key_fingerprint
    ));
    if let Err(err) = local_signer_self_check(store) {
        return Err(format!("重建后的受保护模式密钥自检失败: {err}"));
    }
    match apply_protected_acls(store, &config.owner_sid) {
        Ok(()) => messages.push("已应用受保护模式目录/文件 ACL".to_string()),
        Err(err) => return Err(format!("应用受保护模式 ACL 失败: {err}")),
    }
    Ok((config, messages))
}

fn repair_installation(allow_owner_mismatch: bool) -> Result<String, String> {
    let paths = AppPaths::from_env();
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    let sid = current_user_sid().map_err(|e| e.to_string())?;
    let was_running = service_is_running();
    let mut messages = Vec::new();
    let mut protected_owner: Option<String> = None;
    let mut current_is_owner = false;

    match inspect_protected_dir(&store) {
        ProtectedDirState::Unreadable => {
            messages.push(
                "受保护模式目录存在但无法读取（当前账户可能不是所有者）；保留原配置与密钥，仅继续修复服务。"
                    .to_string(),
            );
            if let Ok(Some(config)) = store.load_config() {
                current_is_owner = config.owner_sid.eq_ignore_ascii_case(&sid);
                protected_owner = Some(config.owner_sid);
            }
        }
        ProtectedDirState::MissingOrEmpty => {
            messages.extend(check_owner_matches_interactive_session(
                allow_owner_mismatch,
            )?);
            let config = store
                .init(&sid)
                .map_err(|err| format!("受保护模式密钥生成失败（修复中止，服务未改动）: {err}"))?;
            messages.push(format!(
                "受保护模式：未发现密钥，已按当前账户生成新密钥（所有者 {}，指纹 {}）",
                config.owner_sid, config.key_fingerprint
            ));
            if let Err(err) = local_signer_self_check(&store) {
                let _ = store.remove();
                return Err(format!("受保护模式密钥自检失败，已回滚新密钥: {err}"));
            }
            match apply_protected_acls(&store, &config.owner_sid) {
                Ok(()) => messages.push("已应用受保护模式目录/文件 ACL".to_string()),
                Err(err) => {
                    let _ = store.remove();
                    return Err(format!("应用受保护模式 ACL 失败，已回滚新密钥: {err}"));
                }
            }
            current_is_owner = true;
            protected_owner = Some(config.owner_sid);
        }
        ProtectedDirState::HasEntries => match store.load_config() {
            Ok(Some(config)) => {
                current_is_owner = config.owner_sid.eq_ignore_ascii_case(&sid);
                protected_owner = Some(config.owner_sid.clone());
                if !current_is_owner {
                    messages.push(format!(
                        "受保护模式：现有所有者是 {}；当前账户 {} 不是所有者，密钥与所有者保留，当前账户仍无法使用界面/服务。",
                        config.owner_sid, sid
                    ));
                    match apply_protected_acls(&store, &config.owner_sid) {
                        Ok(()) => messages.push("已应用受保护模式目录/文件 ACL".to_string()),
                        Err(err) => messages.push(format!(
                            "提示：受保护模式 ACL 应用失败（可能需要所有者或管理员权限）: {err}"
                        )),
                    }
                } else {
                    messages.push(format!(
                        "受保护模式配置有效（所有者 {}，保留原密钥指纹 {}）",
                        config.owner_sid, config.key_fingerprint
                    ));
                    if let Err(check_err) = local_signer_self_check(&store) {
                        messages.push(format!(
                            "提示：现有密钥不可用（{check_err}），按同一所有者重建密钥（旧密钥将被替换）。"
                        ));
                        let rotated = store
                            .rotate_key(&sid)
                            .map_err(|err| format!("按同一所有者重建密钥失败: {err}"))?;
                        messages.push(format!(
                            "受保护模式：已按同一所有者重建密钥（新指纹 {}）",
                            rotated.key_fingerprint
                        ));
                        if let Err(err) = local_signer_self_check(&store) {
                            return Err(format!("重建后的受保护模式密钥自检失败: {err}"));
                        }
                    }
                    match apply_protected_acls(&store, &config.owner_sid) {
                        Ok(()) => messages.push("已应用受保护模式目录/文件 ACL".to_string()),
                        Err(err) => messages.push(format!(
                            "提示：受保护模式 ACL 应用失败（可能需要所有者或管理员权限）: {err}"
                        )),
                    }
                }
            }
            Ok(None) => {
                let (config, rebuild_msgs) = rebuild_protected_for_current_account(
                    &store,
                    &sid,
                    allow_owner_mismatch,
                    "目录存在但没有 config.json/私钥",
                )?;
                messages.extend(rebuild_msgs);
                current_is_owner = config.owner_sid.eq_ignore_ascii_case(&sid);
                protected_owner = Some(config.owner_sid);
            }
            Err(err) if is_permission_error(&err) => {
                messages.push(format!(
                    "受保护模式：无法读取配置（当前账户可能不是所有者）：{err}；保留原配置与密钥，仅继续修复服务。"
                ));
            }
            Err(err) => {
                let reason = err.to_string();
                let (config, rebuild_msgs) = rebuild_protected_for_current_account(
                    &store,
                    &sid,
                    allow_owner_mismatch,
                    &reason,
                )?;
                messages.extend(rebuild_msgs);
                current_is_owner = config.owner_sid.eq_ignore_ascii_case(&sid);
                protected_owner = Some(config.owner_sid);
            }
        },
    }

    match update_service_image_path() {
        Ok(msg) => messages.push(msg),
        Err(err) if is_service_not_installed_error(&err) => {
            messages.push(format!("服务未安装，重新安装: {}", install_service()?));
        }
        Err(err) => return Err(err),
    }

    if let Some(owner_sid) = protected_owner.as_deref() {
        match set_service_owner_only_dacl(owner_sid) {
            Ok(msg) => messages.push(msg),
            Err(err) if current_is_owner => {
                return Err(format!(
                    "受保护模式：当前账户是所有者，但服务 DACL 设置失败；修复中止: {err}"
                ));
            }
            Err(err) => messages.push(format!(
                "提示：服务 DACL 设置失败（当前账户不是所有者）: {err}"
            )),
        }
    }

    if was_running {
        match stop_service() {
            Ok(msg) => {
                messages.push(msg);
                match start_service() {
                    Ok(msg) => messages.push(msg),
                    Err(err) => messages.push(format!(
                        "提示：服务重启失败，请手动启动服务以加载当前二进制: {err}"
                    )),
                }
            }
            Err(err) => messages.push(format!(
                "提示：停止服务失败，无法重启以加载当前二进制: {err}"
            )),
        }
    } else {
        messages.push("服务原本未运行，未自动启动。".to_string());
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
    if let Err(err) = local_signer_self_check(&store) {
        return Err(format!(
            "{}\n受保护模式签名自检失败: {err}",
            messages.join("\n")
        ));
    }
    messages.push(format!(
        "受保护模式签名自检通过（新指纹 {}）",
        rotated.key_fingerprint
    ));
    if service_is_running() {
        if let Err(err) = stop_service() {
            return Err(format!(
                "{}\n密钥已轮换，但停止服务失败，请手动重启服务: {err}",
                messages.join("\n")
            ));
        }
        match start_service() {
            Ok(msg) => messages.push(format!("服务已重启: {msg}")),
            Err(err) => {
                return Err(format!(
                    "{}\n密钥已轮换，但服务启动失败，请手动重启服务: {err}",
                    messages.join("\n")
                ));
            }
        }
    } else {
        messages.push("服务未运行或未安装，无需重启。".to_string());
    }
    Ok(messages.join("\n"))
}

fn reset_owner(allow_owner_mismatch: bool) -> Result<String, String> {
    if !is_current_process_elevated() {
        return Err(
            "重置所有者需要管理员（提权）权限；请以管理员身份运行，或由当前所有者账户执行。"
                .to_string(),
        );
    }
    let paths = AppPaths::from_env();
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    let sid = current_user_sid().map_err(|e| e.to_string())?;
    let mut messages = check_owner_matches_interactive_session(allow_owner_mismatch)?;
    let config = store.reset_owner(&sid).map_err(|e| e.to_string())?;
    apply_protected_acls(&store, &config.owner_sid)?;
    if let Err(err) = local_signer_self_check(&store) {
        return Err(format!(
            "已将所有者重置为 {}（指纹 {}），但签名自检失败: {err}",
            config.owner_sid, config.key_fingerprint
        ));
    }
    messages.push(format!(
        "已将受保护模式所有者重置为 {}，新密钥指纹 {}（签名自检通过）",
        config.owner_sid, config.key_fingerprint
    ));
    if is_service_installed() {
        match set_service_owner_only_dacl(&config.owner_sid) {
            Ok(msg) => messages.push(msg),
            Err(err) => {
                return Err(format!(
                    "{}\n服务 DACL 重建失败: {err}",
                    messages.join("\n")
                ));
            }
        }
    } else {
        messages.push("提示：服务未安装，跳过服务 DACL 设置。".to_string());
    }
    if service_is_running() {
        match stop_service() {
            Ok(stop_msg) => {
                messages.push(stop_msg);
                match start_service() {
                    Ok(start_msg) => messages.push(start_msg),
                    Err(err) => messages.push(format!(
                        "提示：服务重启失败，请手动重启服务以加载新所有者密钥: {err}"
                    )),
                }
            }
            Err(err) => messages.push(format!(
                "提示：停止服务失败，请手动重启服务以加载新所有者密钥: {err}"
            )),
        }
    } else {
        messages.push("服务未运行，无需重启。".to_string());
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

fn enable_protected_mode_interactive() -> Result<String, String> {
    if !is_current_process_elevated() {
        return Err("开启受保护模式需要管理员权限。".to_string());
    }
    let mut messages = Vec::new();
    if !is_service_installed() {
        messages.push(install_with_options(true, false)?);
    } else {
        messages.push(repair_installation(false)?);
    }
    if !service_is_running() {
        match start_service() {
            Ok(message) => messages.push(message),
            Err(err) => messages.push(format!("提示：服务启动失败: {err}")),
        }
    }
    Ok(messages.join("\n"))
}

fn disable_protected_mode_interactive() -> Result<String, String> {
    if !is_current_process_elevated() {
        return Err("关闭受保护模式需要管理员权限。".to_string());
    }
    let paths = AppPaths::from_env();
    let mut messages = Vec::new();
    let was_running = service_is_running();
    if was_running {
        match stop_service() {
            Ok(message) => messages.push(message),
            Err(err) => messages.push(format!("提示：停止服务失败: {err}")),
        }
    }
    if is_service_installed() {
        messages.push(reset_service_default_dacl()?);
    }
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    match store.remove() {
        Ok(true) => messages.push("已删除受保护模式配置与所有者密钥".to_string()),
        Ok(false) => messages.push("受保护模式未初始化".to_string()),
        Err(err) => return Err(format!("删除受保护模式配置/密钥失败: {err}")),
    }
    if was_running {
        match start_service() {
            Ok(message) => messages.push(message),
            Err(err) => messages.push(format!("提示：服务重启失败: {err}")),
        }
    }
    Ok(messages.join("\n"))
}

fn uninstall_with_options(keep_data: bool) -> Result<String, String> {
    let paths = AppPaths::from_env();
    let mut messages = Vec::new();

    let _ = stop_service();
    match uninstall_service() {
        Ok(msg) => messages.push(msg),
        Err(err) if is_service_not_installed_error(&err) => messages.push(err),
        Err(err) => {
            // 服务仍可能存在：不要删除密钥与数据，避免半卸载状态。
            return Err(format!(
                "卸载服务失败，已保留受保护模式密钥与数据（避免服务仍在但密钥被删）: {err}"
            ));
        }
    }

    remove_run_entry(&mut messages);
    cleanup_wfp(&mut messages);

    // 密钥与受保护模式配置始终删除（即使 --keep-data）。
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    match store.remove() {
        Ok(true) => messages.push("已删除受保护模式配置与所有者密钥".to_string()),
        Ok(false) => messages.push("受保护模式未初始化，无需删除密钥".to_string()),
        Err(err) => messages.push(format!("提示：删除受保护模式配置/密钥失败: {err}")),
    }
    if store.config_path().exists() || store.key_path().exists() {
        messages.push(
            "警告：受保护模式配置/密钥文件仍存在，请由所有者账户重试卸载或手动清理。".to_string(),
        );
    }

    if keep_data {
        messages.push(format!(
            "已保留数据目录: {} 与 {}（受保护模式密钥已删除，重装会生成新密钥）",
            paths.service_data_dir().display(),
            paths.local_data_dir().display()
        ));
    } else {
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
    if !is_current_process_elevated() {
        messages.push(
            "提示：当前进程未以管理员身份运行，服务与 WFP 清理可能失败，将尽力继续清理其余内容。"
                .to_string(),
        );
    }
    let _ = stop_service();
    match uninstall_service() {
        Ok(msg) => messages.push(msg),
        Err(err) if is_service_not_installed_error(&err) => {
            messages.push(format!("服务未安装，跳过删除: {err}"));
        }
        Err(err) => {
            messages.push(format!("提示：删除服务失败（将继续清理其余内容）: {err}"));
            messages.push(
                "提示：服务可能仍存在，请确认权限后重试 --recover 或 --uninstall-service。"
                    .to_string(),
            );
        }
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
    println!("  --install-service [--protected-mode] [--allow-owner-mismatch]");
    println!("                       安装 Windows 服务（需管理员；--protected-mode 生成新所有者密钥并收紧 DACL）");
    println!(
        "  --uninstall-service [--keep-data]    卸载服务、清理 WFP/启动项与所有者密钥（需管理员）"
    );
    println!("  --repair [--allow-owner-mismatch]    修复/更新服务注册路径与受保护模式（保留可用密钥，需管理员）");
    println!("  --rotate-key         轮换受保护模式所有者密钥（当前用户须为所有者）");
    println!("  --reset-owner [--allow-owner-mismatch]");
    println!("                       重置受保护模式所有者与密钥（需管理员/所有者）");
    println!("  --migrate            迁移旧版审计日志与规则导出数据");
    println!("  --recover            清理本程序留下的服务/WFP/密钥/数据（需管理员）");
    println!("  --start-service      启动 Windows 服务（需管理员）");
    println!("  --stop-service       停止 Windows 服务（需管理员）");
    println!("  --enable-protected-mode  以当前登录账户为所有者开启受保护模式（需管理员）");
    println!("  --disable-protected-mode 关闭受保护模式并删除密钥、恢复服务默认权限（需管理员/所有者）");
    println!("  --elevated-ipc <请求文件> <响应文件>  提权助手：读取请求并经控制面发送");
    println!("  --allow-owner-mismatch  提权账户与当前交互登录账户不同时仍继续（所有者=提权账户，需显式确认）");
    println!("  --version            显示版本");
    println!("  --help               显示本帮助");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decide_owner_mismatch_cases() {
        let current = "S-1-5-21-1000-2000-3000-1001";
        let other = "S-1-5-21-1000-2000-3000-1002";
        assert_eq!(
            decide_owner_mismatch(None, current, false),
            OwnerMismatchDecision::Skipped
        );
        assert_eq!(
            decide_owner_mismatch(None, current, true),
            OwnerMismatchDecision::Skipped
        );
        assert_eq!(
            decide_owner_mismatch(Some(current), current, false),
            OwnerMismatchDecision::Match
        );
        assert_eq!(
            decide_owner_mismatch(Some(&current.to_ascii_lowercase()), current, false),
            OwnerMismatchDecision::Match
        );
        assert_eq!(
            decide_owner_mismatch(Some(other), current, false),
            OwnerMismatchDecision::MismatchDenied
        );
        assert_eq!(
            decide_owner_mismatch(Some(other), current, true),
            OwnerMismatchDecision::MismatchAllowed
        );
    }

    #[test]
    fn permission_error_classification() {
        let denied = ProtectedError::Io(std::io::Error::from_raw_os_error(5));
        assert!(is_permission_error(&denied));
        let sharing = ProtectedError::Io(std::io::Error::from_raw_os_error(32));
        assert!(is_permission_error(&sharing));
        let not_found =
            ProtectedError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"));
        assert!(!is_permission_error(&not_found));
        assert!(!is_permission_error(&ProtectedError::InvalidConfig(
            "bad".to_string()
        )));
    }

    #[test]
    fn elevation_and_interactive_session_queries_do_not_panic() {
        let _ = is_current_process_elevated();
        if let Some(sid) = interactive_session_sid() {
            assert!(sid.starts_with("S-1-"), "unexpected interactive sid: {sid}");
        }
    }

    #[test]
    fn inspect_protected_dir_classifies_missing_empty_and_entries() {
        let base = std::env::temp_dir().join(format!(
            "wag-main-inspect-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = ProtectedStore::from_data_dir(&base);
        assert_eq!(
            inspect_protected_dir(&store),
            ProtectedDirState::MissingOrEmpty
        );
        std::fs::create_dir_all(store.root()).unwrap();
        assert_eq!(
            inspect_protected_dir(&store),
            ProtectedDirState::MissingOrEmpty
        );
        std::fs::write(store.root().join("stray.txt"), b"x").unwrap();
        assert_eq!(inspect_protected_dir(&store), ProtectedDirState::HasEntries);
        let _ = std::fs::remove_dir_all(&base);
    }
}
