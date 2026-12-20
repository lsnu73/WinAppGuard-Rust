# egui悬浮提示纯文本不可交互指针移入即消失

- 影响范围：网络连接远端地址 IP 归属提示、状态栏“服务在线”模块网格以及所有用 `Response::on_hover_text` 生成的悬浮提示。
- 复现条件：鼠标悬浮在带提示的控件上弹出提示框后，尝试把指针移到提示框内部查看或复制内容。

## 表象

提示框在指针离开源控件的瞬间消失，无法把鼠标移到提示文字上；状态栏模块网格提示带滚动条，也无法停留后滚动查看。

## 根因

egui 0.38 的 `Tooltip` 只在前一帧检测到提示层内存在 `enabled && sense.interactive()` 的控件时，才让提示框可交互并保持打开（`crates/ui` 依赖的 `egui::containers::tooltip::Tooltip::should_show_tooltip`/`had_interactive_widgets`）。默认提示内容是不带交互感知的纯 `Label`（tooltip 内 `selectable_labels` 被强制设为 `false`），因此指针一离开源控件就关闭。另外 tooltip 内滚动会触发“滚动后隐藏提示”的保护逻辑，带 `ScrollArea` 的长列表放在 tooltip 中不可靠。

## 已采用的修复

在 `crates/ui/src/design.rs` 新增 `ResponseTooltipExt::hover_tip` 与 `interactive_tooltip`：通过 `on_hover_ui` 渲染提示，并在闭包内设置 `ui.style_mut().interaction.selectable_labels = true` 后用可换行 `Label` 展示正文，使提示框包含可交互控件，指针移入或路径经过时保持打开，同时正文可选中、Ctrl+C 复制。全 UI 的 `on_hover_text` 调用统一替换为 `.hover_tip(...)`；`label_with_tooltip`/`hover_label`/`truncated_label` 也改走 `hover_tip`。状态栏“服务在线”从悬浮 tooltip 改为 `egui::Popup` 点击弹层：`service_status_popup` 置于 `Popup::from_toggle_button_response`（`.close_behavior(CloseOnClickOutside)`、`RectAlign::TOP_START`），徽标 `interact(Sense::click())` 并显示手型光标，内容设置 `selectable_labels = true`，点击外部或按 Esc 关闭，内部 `ScrollArea` 可正常滚动。

## 复发防护

需要悬浮查看/复制详情统一使用 `design::ResponseTooltipExt::hover_tip` 或 `design::interactive_tooltip`，新增提示禁止再直接调用 `on_hover_text`/`on_hover_ui`（`on_hover_ui` 必须以 `interactive_tooltip` 或等价的 `selectable_labels = true` 开头）；含 `ScrollArea`、按钮等需要稳定停留/滚动的长内容改用 `design::confirm_popup` 同类的 `egui::Popup` 点击弹层。`cargo check -p ui --tests` 保证类型层接口收口。

## 修订缘由

空 —— 未修订。修复回退或防护失效时在此写明。

## 相关功能代码

- 功能文档：[../界面外壳与连接扫描.md](../界面外壳与连接扫描.md)
- 触发位置：`crates/ui/src/design.rs:ResponseTooltipExt::hover_tip`、`crates/ui/src/design.rs:interactive_tooltip`、`crates/ui/src/app/shell.rs:service_status_popup`、`crates/ui/src/app/shell.rs:status_bar`
