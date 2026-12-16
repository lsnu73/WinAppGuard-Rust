//! `svc` 命令行入口（非破坏性参数）集成测试。

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_svc"))
        .args(args)
        .output()
        .expect("spawn svc binary")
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
    assert!(stdout(&version).starts_with("svc "));
    assert!(stdout(&version).contains(env!("CARGO_PKG_VERSION")));

    let help = run(&["--help"]);
    assert!(help.status.success());
    let text = stdout(&help);
    assert!(text.contains("--console"));
    assert!(text.contains("--selftest"));
    assert!(text.contains("--install-service"));
}

#[test]
fn unknown_argument_and_elevated_placeholder_exit_two() {
    let unknown = run(&["--definitely-unknown"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(stderr(&unknown).contains("未知参数"));

    let elevated = run(&["--elevated-ipc"]);
    assert_eq!(elevated.status.code(), Some(2));
    assert!(stderr(&elevated).contains("用法"));
}

#[test]
fn selftest_passes_end_to_end() {
    let output = run(&["--selftest"]);
    let out = stdout(&output);
    let err = stderr(&output);
    assert!(
        output.status.success(),
        "selftest 失败（status={:?}）\nstdout:\n{out}\nstderr:\n{err}",
        output.status.code()
    );
    assert!(out.contains("SELFTEST PASSED"), "stdout:\n{out}");
    assert!(out.contains("[PASS] status.serviceName"));
    assert!(out.contains("[PASS] status.module.rules"));
    assert!(out.contains("[PASS] status.module.audit"));
    assert!(out.contains("[PASS] status.module.dns"));
    assert!(out.contains("[PASS] status.module.config-integrity"));
    assert!(out.contains("[PASS] status.module.traffic"));
    assert!(out.contains("[PASS] status.module.new-program-guard"));
    assert!(out.contains("[PASS] status.module.antiscan"));
    assert!(out.contains("[PASS] status.module.lan"));
    assert!(out.contains("[PASS] ping"));
    assert!(out.contains("[PASS] unknown_command"));
    assert!(out.contains("[PASS] version_mismatch"));
    assert!(out.contains("[PASS] auth.challenge"));
}
