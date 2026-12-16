use std::process::ExitCode;
use wfp::{description_prefix, format_guid, format_guid_braced, WfpEngine, WfpError, WfpResult};

const FEATURE: &str = "Smoke";

fn default_target() -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    format!(r"{root}\System32\notepad.exe")
}

fn run(target: &str) -> WfpResult<()> {
    let engine = WfpEngine::open(false)?;
    let sublayer = engine.ensure_sublayer(false)?;
    println!(
        "子层就绪: key={} weight=0x{:04X} persistent={}",
        format_guid_braced(&sublayer.key),
        sublayer.weight,
        sublayer.persistent
    );

    let prefix = description_prefix(FEATURE);
    let stale = engine.remove_filters_with_prefix(&prefix)?;
    if stale > 0 {
        println!("已清理上次遗留的 Smoke 过滤器: {stale}");
    }

    let ids = engine.add_program_block(FEATURE, target, false, "smoke-test")?;
    println!(
        "已添加程序阻断过滤器: target={target} v4_id={} v6_id={}",
        ids[0], ids[1]
    );

    let smoke = engine.filters_with_prefix(&prefix)?;
    if smoke.len() != 2 {
        return Err(WfpError::InvalidFilter(format!(
            "期望 2 条 Smoke 过滤器（V4+V6），实际 {}",
            smoke.len()
        )));
    }
    for filter in &smoke {
        println!(
            "  过滤器 key={} layer={} action=0x{:X} weight=0x{:X} desc={}",
            format_guid(&filter.key),
            format_guid(&filter.layer_key),
            filter.action_type,
            filter.weight,
            filter.description
        );
    }

    match engine.read_sublayer_sddl() {
        Ok(sddl) => println!("子层 SDDL: {sddl}"),
        Err(err) => println!("读取子层 SDDL 失败（不影响功能测试）: {err}"),
    }
    if let Some(filter) = smoke.first() {
        match engine.read_filter_sddl(&filter.key) {
            Ok(sddl) => println!("过滤器 SDDL: {sddl}"),
            Err(err) => println!("读取过滤器 SDDL 失败（不影响功能测试）: {err}"),
        }
    }

    let removed = engine.remove_filters_with_prefix(&prefix)?;
    if removed != 2 {
        return Err(WfpError::InvalidFilter(format!(
            "清理期望删除 2 条，实际删除 {removed}"
        )));
    }
    let remaining = engine.filters_with_prefix(&prefix)?;
    if !remaining.is_empty() {
        return Err(WfpError::InvalidFilter(format!(
            "清理后仍残留 {} 条 Smoke 过滤器",
            remaining.len()
        )));
    }
    println!("清理完成: 删除 2 条，剩余 0 条");
    Ok(())
}

fn main() -> ExitCode {
    let target = std::env::args().nth(1).unwrap_or_else(default_target);
    print!("WAG WFP Smoke: ");
    match run(&target) {
        Ok(()) => {
            println!("通过");
            ExitCode::SUCCESS
        }
        Err(err) => {
            if err.is_access_denied() {
                eprintln!("失败：{err}");
                eprintln!(
                    "提示：请在管理员 PowerShell/终端中运行 wfp-smoke.exe 以验证 WFP 写入路径。"
                );
                ExitCode::from(2)
            } else {
                eprintln!("失败：{err}");
                ExitCode::from(1)
            }
        }
    }
}
