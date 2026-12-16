//! `ui` 命令行与无窗口自检入口集成测试。

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    let temp = std::env::temp_dir().join(format!("wag-ui-cli-{}", std::process::id()));
    Command::new(env!("CARGO_BIN_EXE_ui"))
        .args(args)
        .env("WAG_LOCAL_DATA_DIR", temp.join("local"))
        .env("WAG_SERVICE_DATA_DIR", temp.join("service"))
        .output()
        .expect("spawn ui binary")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn version_and_help_exit_zero() {
    let version = run(&["--version"]);
    assert!(version.status.success());
    assert!(stdout(&version).starts_with("ui "));
    assert!(stdout(&version).contains(env!("CARGO_PKG_VERSION")));

    let help = run(&["--help"]);
    assert!(help.status.success());
    let text = stdout(&help);
    assert!(text.contains("--check"));
    assert!(text.contains("--version"));
}

#[test]
fn unknown_argument_exits_two() {
    let output = run(&["--unknown-option"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("未知参数"));
}

#[test]
fn headless_check_succeeds_and_scans_connections() {
    let output = run(&["--check"]);
    let out = stdout(&output);
    let err = stderr(&output);
    assert!(
        output.status.success(),
        "ui --check 失败（status={:?}）\nstdout:\n{out}\nstderr:\n{err}",
        output.status.code()
    );
    assert!(out.contains("界面设置文件"));
    assert!(out.contains("中文字体:"));
    assert!(out.contains("TCP 连接扫描成功"));
    assert!(out.contains("UI CHECK OK"), "stdout:\n{out}");
}
