# crate 命名为 core 导致派生宏解析失败

- 影响范围：`crates/corelib` 所在 workspace 的 `cargo test` 与 doctest；任何使用 `thiserror` 或展开 `::core::` 的宏的 crate。
- 复现条件：将基础库包名与 lib 名设为 `core`，并在该 crate 中使用 `#[derive(thiserror::Error)]` 或 serde 等会生成 `::core::` 路径的派生宏后运行 `cargo test --workspace`。

## 表象

```text
   Doc-tests core
error[E0433]: cannot find `write` in `core`
 --> crates\core\src\event_log.rs:8:17
  |
8 | #[derive(Debug, Error)]
  |                 ^^^^^ could not find `write` in `core`
error[E0433]: cannot find `fmt` in `core`
error[E0433]: cannot find `convert` in `core`
```

普通 `cargo check` 可编译，但 `cargo test --workspace` 在 Doc-tests 阶段失败，错误来自 `thiserror` 派生宏展开的 `::core::fmt`、`::core::option` 等路径。

## 根因

Rust 自带 sysroot crate `core`。把 workspace 内的包命名为 `core` 后，Cargo 传给 rustc 的 extern crate 名与环境中的 sysroot `core` 冲突，派生宏生成的绝对路径 `::core::...` 被解析到本项目的 `core` 包而不是 Rust 标准核心库，导致找不到标准模块。

## 已采用的修复

将基础库目录与包名/库名从 `core` 改为 `corelib`，同步更新 `Cargo.toml`、各 crate 依赖项、`use corelib::...` 引用、文档与测试；同时在 `docs/atlas/README.md` 协作约定中列为禁改项。

## 复发防护

CI 工作流 `.github/workflows/ci.yml` 执行 `cargo test --workspace`，会编译并运行 doctest，重命名回 `core` 会复现 E0433；`crates/corelib`、`crates/rules`、`crates/history`、`crates/configguard`、`crates/npcap`、`crates/traffic` 等 workspace crate 的单测/文档测试在每次 CI 中继续覆盖派生宏使用。

## 修订缘由

P5/P6 新增 `antiscan`、`lan` crate 继续遵守短名且不命名为 `core`，workspace 成员与 CI 构建覆盖新 crate。 P7–P9 复核：新增 `protected`/`ids`/`netdetect`/`processmon`/`incidents` crate 均使用非冲突短名，未使用 `core`。

## 相关功能代码

- 功能文档：[../features/状态与日志存储/README.md](../features/状态与日志存储/README.md)
- 触发位置：`Cargo.toml` 工作区成员与 `crates/corelib/Cargo.toml` 包名 `name = "corelib"`
