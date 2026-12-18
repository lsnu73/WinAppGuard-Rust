# eframe未启用clipboard导致Ctrl+C不写系统剪贴板

- 影响范围：`ui.exe` 所有页面的文本选择复制，包括连接页、规则页、日志页与设置页。
- 复现条件：根 `Cargo.toml` 对 `eframe` 使用 `default-features = false` 且未启用 `clipboard` 特性；用户在 egui 标签中拖选文本后按 Ctrl+C。

## 表象

文本在界面上可以拖选高亮，但按 Ctrl+C 后粘贴到记事本或其它程序仍是旧内容或空内容；egui 内部复制命令已发送，系统剪贴板没有更新。

## 根因

`eframe` 关闭默认特性时 `egui-winit/clipboard` 未启用，`egui_winit::clipboard::Clipboard` 没有初始化 `arboard`，退化为进程内字符串假剪贴板。`OutputCommand::CopyText` 只写入该内部字符串，不会调用 Windows 系统剪贴板。

## 已采用的修复

根 `Cargo.toml` 的 `eframe` 特性清单加入 `clipboard`，解析到 `egui-winit/clipboard` 与 `arboard 3.7.0`；`Cargo.lock` 同步依赖。egui 标签选择复制与 `TextEdit` 的 Ctrl+C 均恢复写系统剪贴板。

## 复发防护

根 `Cargo.toml` 的 `eframe` 特性清单保留 `clipboard`；增删 `eframe` 特性时用 `cargo tree -p ui -e features` 确认 `egui-winit/clipboard` 与 `arboard` 仍被启用，并手动回归选中任意页面文本按 Ctrl+C 粘贴到记事本。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../界面外壳与连接扫描.md](../界面外壳与连接扫描.md)
- 触发位置：`Cargo.toml` 的 `eframe` 特性清单、`crates/ui/src/app.rs:WagApp::ui`
