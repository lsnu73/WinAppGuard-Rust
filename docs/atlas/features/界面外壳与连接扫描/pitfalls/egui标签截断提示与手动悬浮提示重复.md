# egui 表格单元格悬浮显示两遍完整内容

- 影响范围：表格、窄容器中使用 `egui::Label` 且被截断的文本，代码又额外调用 `on_hover_text` 展示同内容。
- 复现条件：文本超过列宽被 egui `Label` 视为可截断并设置 `galley.elided=true`，同时响应对同一内容调用 `on_hover_text`。

## 表象

鼠标悬浮在配置项列表等表格单元格上时，同时弹出两个内容相同的完整文本提示。

## 根因

egui 0.38 的 `egui::Label` 默认 `show_tooltip_when_elided=true`，文本被截断时自动注册一个悬浮提示；代码又手动调用 `.on_hover_text(完整内容)`，同一响应派生两个提示。

## 已采用的修复

在 `crates/ui/src/design.rs` 新增 `label_with_tooltip`、`hover_label`、`truncated_label`：先设置 `.show_tooltip_when_elided(false)` 关闭 `Label` 自动提示，再统一挂一次手动提示；防护配置项/事件及连接、联网权限、记录、DNS、流量、IDS、网络检测、局域网、事件链、健康度等表格单元格改用这些辅助函数。

## 复发防护

表格单元格文本统一经 `crates/ui/src/design.rs:hover_label`、`label_with_tooltip` 或 `truncated_label` 构造；新增列禁止直接写 `ui.label(...).on_hover_text(...)`，否则会重新引入双提示。

## 修订缘由

空 —— 未修订。修复回退或防护失效时在此写明。

## 相关功能代码

- 功能文档：[../界面外壳与连接扫描.md](../界面外壳与连接扫描.md)
- 触发位置：`crates/ui/src/design.rs:hover_label`、`crates/ui/src/design.rs:label_with_tooltip`、`crates/ui/src/design.rs:truncated_label`
